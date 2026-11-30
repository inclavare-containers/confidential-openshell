// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Per-sandbox guest image-pull and KBS egress.

use crate::driver::{KUBE_API_TIMEOUT, KubernetesDriverError};
use crate::isolation::pair_role_labels;
use crate::sandbox_runtime::pair_label_value;
use http::{Uri, uri::Authority};
use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::api::networking::v1::{
    IPBlock, NetworkPolicy, NetworkPolicyEgressRule, NetworkPolicyPeer, NetworkPolicyPort,
    NetworkPolicySpec,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, OwnerReference};
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
use kube::api::{Api, ObjectMeta, PostParams};
use std::collections::BTreeSet;
use std::net::SocketAddr;

pub(super) type Targets = BTreeSet<SocketAddr>;

pub(super) fn targets(workload: &Pod, cdh: &str) -> Result<Targets, toml::de::Error> {
    let cdh: toml::Value = toml::from_str(cdh)?;
    let mut targets = Targets::new();
    if let Some(kbs) = cdh.get("kbc").and_then(|kbc| kbc.get("url")) {
        targets.extend(kbs.as_str().and_then(url_target));
    }
    if let Some(proxy) = cdh
        .get("image")
        .and_then(|image| image.get("image_pull_proxy"))
        .and_then(|proxy| proxy.get("https_proxy"))
    {
        targets.extend(proxy.as_str().and_then(url_target));
    } else if let Some(spec) = &workload.spec {
        targets.extend(
            spec.containers
                .iter()
                .chain(spec.init_containers.as_deref().unwrap_or_default())
                .filter_map(|container| container.image.as_deref())
                .filter_map(registry_target),
        );
    }
    Ok(targets)
}

fn registry_target(image: &str) -> Option<SocketAddr> {
    let (registry, _) = image.split_once('/')?;
    authority_target(&registry.parse().ok()?, 443)
}

fn url_target(url: &str) -> Option<SocketAddr> {
    let uri: Uri = url.parse().ok()?;
    let port = match uri.scheme_str()? {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    authority_target(uri.authority()?, port)
}

fn authority_target(authority: &Authority, default_port: u16) -> Option<SocketAddr> {
    let host = authority.host();
    let ip = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .ok()?;
    let host_and_port = authority.as_str().rsplit('@').next()?;
    let port = if host_and_port == host {
        default_port
    } else {
        authority.port_u16()?
    };
    Some(SocketAddr::new(ip, port))
}

fn policy_spec(sandbox_id: &str, targets: &Targets) -> NetworkPolicySpec {
    let egress = targets
        .iter()
        .map(|target| {
            let prefix = if target.is_ipv4() { 32 } else { 128 };
            NetworkPolicyEgressRule {
                to: Some(vec![NetworkPolicyPeer {
                    ip_block: Some(IPBlock {
                        cidr: format!("{}/{prefix}", target.ip()),
                        ..Default::default()
                    }),
                    ..Default::default()
                }]),
                ports: Some(vec![NetworkPolicyPort {
                    port: Some(IntOrString::Int(i32::from(target.port()))),
                    protocol: Some("TCP".into()),
                    ..Default::default()
                }]),
            }
        })
        .collect();
    NetworkPolicySpec {
        pod_selector: LabelSelector {
            match_labels: Some(pair_role_labels(&pair_label_value(sandbox_id), "workload")),
            ..Default::default()
        },
        policy_types: Some(vec!["Egress".into()]),
        egress: Some(egress),
        ..Default::default()
    }
}

pub(super) async fn ensure_policy(
    api: &Api<NetworkPolicy>,
    namespace: &str,
    sandbox_id: &str,
    owner: OwnerReference,
    targets: &Targets,
) -> Result<(), KubernetesDriverError> {
    let name = format!("os-guest-egress-{}", sandbox_id.to_ascii_lowercase());
    let spec = policy_spec(sandbox_id, targets);
    let params = PostParams::default();
    let operation = async {
        loop {
            let result = match api
                .get_opt(&name)
                .await
                .map_err(KubernetesDriverError::from_kube)?
            {
                None => {
                    api.create(
                        &params,
                        &NetworkPolicy {
                            metadata: ObjectMeta {
                                name: Some(name.clone()),
                                namespace: Some(namespace.into()),
                                owner_references: Some(vec![owner.clone()]),
                                ..Default::default()
                            },
                            spec: Some(spec.clone()),
                        },
                    )
                    .await
                }
                Some(mut existing) => {
                    if !matches!(existing.metadata.owner_references.as_deref(), Some([reference])
                        if reference.kind == owner.kind && reference.name == owner.name
                            && reference.uid == owner.uid)
                    {
                        return Err(KubernetesDriverError::Precondition(format!(
                            "guest egress NetworkPolicy {namespace}/{name} is not owned by Sandbox {} (UID {})",
                            owner.name, owner.uid,
                        )));
                    }
                    // Kubernetes can omit an empty egress list in its response.
                    if let Some(stored) = existing.spec.as_mut() {
                        stored.egress.get_or_insert_with(Vec::new);
                    }
                    if existing.spec.as_ref() == Some(&spec) {
                        return Ok(());
                    }
                    existing.spec = Some(spec.clone());
                    api.replace(&name, &params, &existing).await
                }
            };
            match result {
                Ok(_) => return Ok(()),
                Err(kube::Error::Api(error)) if error.code == 409 => tokio::task::yield_now().await,
                Err(error) => return Err(KubernetesDriverError::from_kube(error)),
            }
        }
    };
    tokio::time::timeout(KUBE_API_TIMEOUT, operation)
        .await
        .map_err(|_| {
            KubernetesDriverError::Message(format!(
                "timed out ensuring guest egress NetworkPolicy {namespace}/{name}"
            ))
        })?
}
