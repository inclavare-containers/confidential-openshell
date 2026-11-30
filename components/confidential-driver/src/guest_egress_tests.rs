// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

mod guest_egress_policies {
    use super::*;
    use http::{Method, StatusCode};
    use serde_json::{Value, json};

    const POLICIES: &str = "/apis/networking.k8s.io/v1/namespaces/openshell/networkpolicies";
    const POLICY_A: &str =
        "/apis/networking.k8s.io/v1/namespaces/openshell/networkpolicies/os-guest-egress-sandbox-a";
    const POLICY_B: &str =
        "/apis/networking.k8s.io/v1/namespaces/openshell/networkpolicies/os-guest-egress-sandbox-b";

    fn workload(images: &[&str], init_images: &[&str]) -> Pod {
        let containers = |images: &[&str]| {
            images
                .iter()
                .enumerate()
                .map(|(i, image)| {
                    json!({
                        "name": format!("container-{i}"), "image": image,
                    })
                })
                .collect::<Vec<_>>()
        };
        serde_json::from_value(json!({"spec": {
            "containers": containers(images), "initContainers": containers(init_images),
        }}))
        .unwrap()
    }

    fn addresses(endpoints: &[&str]) -> guest_egress::Targets {
        endpoints
            .iter()
            .map(|endpoint| endpoint.parse().unwrap())
            .collect()
    }

    fn owner(sandbox: &str, uid: &str) -> OwnerReference {
        sandbox_runtime_sandbox_owner_reference(sandbox, uid, "agents.x-k8s.io/v1beta1", false)
    }

    fn stored_policy(owner: &OwnerReference, version: &str, spec: Value) -> Value {
        json!({
            "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": "os-guest-egress-sandbox-a", "namespace": "openshell",
                "uid": "policy-uid", "ownerReferences": [owner], "resourceVersion": version},
            "spec": spec,
        })
    }

    fn policy_spec(pair: &str, endpoints: &[(&str, u16)]) -> Value {
        let egress: Vec<_> = endpoints.iter().map(|(cidr, port)| json!({
            "to": [{"ipBlock": {"cidr": cidr}}], "ports": [{"protocol": "TCP", "port": port}],
        })).collect();
        json!({"podSelector": {"matchLabels": {BOUNDARY_PAIR_LABEL: pair,
            BOUNDARY_ROLE_LABEL: "workload"}}, "policyTypes": ["Egress"], "egress": egress})
    }

    fn not_found(path: &'static str) -> KubeTestStep {
        (
            Method::GET,
            path,
            kube_test_not_found("networkpolicies", path.rsplit('/').next().unwrap()),
        )
    }

    fn respond(method: Method, path: &'static str, body: Value) -> KubeTestStep {
        (method, path, kube_test_response(StatusCode::OK, body))
    }

    fn conflict(method: Method, path: &'static str) -> KubeTestStep {
        (
            method,
            path,
            kube_test_response(
                StatusCode::CONFLICT,
                json!({
                    "kind": "Status", "apiVersion": "v1", "status": "Failure",
                    "reason": if path == POLICIES { "AlreadyExists" } else { "Conflict" },
                    "message": "concurrent write", "code": 409,
                }),
            ),
        )
    }

    async fn ensure(
        driver: &KubernetesComputeDriver,
        sandbox: &str,
        owner: OwnerReference,
        targets: &guest_egress::Targets,
    ) -> Result<(), KubernetesDriverError> {
        let api = Api::namespaced(driver.client.clone(), "openshell");
        guest_egress::ensure_policy(&api, "openshell", sandbox, owner, targets).await
    }

    #[test]
    fn guest_egress_uses_ip_registries_from_workload_and_init_containers() {
        let pod = workload(
            &[
                "192.0.2.2:5000/agent:latest",
                "registry.test:5000/sidecar",
                "agent:tag",
            ],
            &[
                "[2001:db8::2]:5443/bootstrap",
                "192.0.2.2:5000/workspace",
                "192.0.2.1/attach",
            ],
        );
        let result = guest_egress::targets(&pod, "[kbc]\nurl = 'https://[2001:db8::1]'").unwrap();
        assert_eq!(
            result,
            addresses(&[
                "192.0.2.1:443",
                "192.0.2.2:5000",
                "[2001:db8::1]:443",
                "[2001:db8::2]:5443"
            ])
        );
    }

    #[test]
    fn guest_egress_proxy_replaces_registry_targets_and_keeps_kbs_independent() {
        let pod = workload(&["192.0.2.2:5000/agent", "ghcr.io/example/agent"], &[]);
        for (proxy, expected) in [
            ("http://192.0.2.3:3128", "192.0.2.3:3128"),
            ("http://192.0.2.3", "192.0.2.3:80"),
            ("https://[2001:db8::3]", "[2001:db8::3]:443"),
        ] {
            let cdh = format!(
                "[kbc]\nurl = 'https://192.0.2.1:8443'\n[image.image_pull_proxy]\nhttps_proxy = '{proxy}'\nno_proxy = '192.0.2.2'"
            );
            assert_eq!(
                guest_egress::targets(&pod, &cdh).unwrap(),
                addresses(&["192.0.2.1:8443", expected])
            );
        }
        let domains = "[kbc]\nurl = 'https://kbs.test:8443'\n[image.image_pull_proxy]\nhttps_proxy = 'http://proxy.test:3128'";
        assert!(guest_egress::targets(&pod, domains).unwrap().is_empty());
    }

    #[tokio::test]
    async fn guest_egress_keeps_sandboxes_separate_and_replaces_old_image_targets() {
        let owner_a = owner("sandbox-a", "uid-a");
        let owner_b = owner("sandbox-b", "uid-b");
        let cdh = "[kbc]\nurl = 'https://kbs.test'";
        let init = ["[2001:db8::1]/bootstrap"];
        let before = guest_egress::targets(&workload(&["192.0.2.1:5000/old"], &init), cdh).unwrap();
        let after = guest_egress::targets(&workload(&["192.0.2.2:5000/new"], &init), cdh).unwrap();
        let other = guest_egress::targets(&workload(&["ghcr.io/example/agent"], &[]), cdh).unwrap();
        let old_spec = policy_spec(
            "sandbox-a",
            &[("192.0.2.1/32", 5000), ("2001:db8::1/128", 443)],
        );
        let new_spec = policy_spec(
            "sandbox-a",
            &[("192.0.2.2/32", 5000), ("2001:db8::1/128", 443)],
        );
        let old = stored_policy(&owner_a, "11", old_spec.clone());
        let new = stored_policy(&owner_a, "12", new_spec.clone());
        let mut empty = stored_policy(&owner_b, "21", policy_spec("sandbox-b", &[]));
        empty["metadata"]["name"] = json!("os-guest-egress-sandbox-b");
        empty["spec"].as_object_mut().unwrap().remove("egress");
        let (driver, steps, bodies) = scripted_driver(
            KubernetesComputeConfig::default(),
            vec![
                not_found(POLICY_A),
                respond(Method::POST, POLICIES, old.clone()),
                not_found(POLICY_B),
                respond(Method::POST, POLICIES, empty.clone()),
                respond(Method::GET, POLICY_A, old),
                respond(Method::PUT, POLICY_A, new.clone()),
                respond(Method::GET, POLICY_A, new),
                respond(Method::GET, POLICY_B, empty),
            ],
        );

        ensure(&driver, "sandbox-a", owner_a.clone(), &before)
            .await
            .unwrap();
        ensure(&driver, "sandbox-b", owner_b.clone(), &other)
            .await
            .unwrap();
        ensure(&driver, "sandbox-a", owner_a.clone(), &after)
            .await
            .unwrap();
        ensure(&driver, "sandbox-a", owner_a.clone(), &after)
            .await
            .unwrap();
        ensure(&driver, "sandbox-b", owner_b.clone(), &other)
            .await
            .unwrap();

        assert!(steps.lock().unwrap().is_empty());
        let bodies = bodies.lock().unwrap();
        assert_eq!(bodies.len(), 3);
        assert_eq!(bodies[0]["metadata"]["ownerReferences"], json!([owner_a]));
        assert_eq!(bodies[0]["spec"], old_spec);
        assert_eq!(bodies[1]["metadata"]["ownerReferences"], json!([owner_b]));
        assert_eq!(bodies[1]["spec"], policy_spec("sandbox-b", &[]));
        assert_eq!(bodies[2]["metadata"]["resourceVersion"], "11");
        assert_eq!(bodies[2]["metadata"]["uid"], "policy-uid");
        assert_eq!(bodies[2]["spec"], new_spec);
    }

    #[tokio::test]
    async fn guest_egress_conflicts_are_reread_for_both_create_and_replace() {
        let owner = owner("sandbox-a", "uid-a");
        let wanted = policy_spec("sandbox-a", &[("192.0.2.1/32", 5000)]);
        let (driver, steps, bodies) = scripted_driver(
            KubernetesComputeConfig::default(),
            vec![
                not_found(POLICY_A),
                conflict(Method::POST, POLICIES),
                respond(
                    Method::GET,
                    POLICY_A,
                    stored_policy(&owner, "31", policy_spec("sandbox-a", &[])),
                ),
                conflict(Method::PUT, POLICY_A),
                respond(
                    Method::GET,
                    POLICY_A,
                    stored_policy(&owner, "32", policy_spec("sandbox-a", &[])),
                ),
                respond(
                    Method::PUT,
                    POLICY_A,
                    stored_policy(&owner, "33", wanted.clone()),
                ),
            ],
        );
        ensure(&driver, "sandbox-a", owner, &addresses(&["192.0.2.1:5000"]))
            .await
            .unwrap();

        assert!(steps.lock().unwrap().is_empty());
        let bodies = bodies.lock().unwrap();
        assert_eq!(bodies[1]["metadata"]["resourceVersion"], "31");
        assert_eq!(bodies[2]["metadata"]["resourceVersion"], "32");
        assert!(bodies.iter().all(|body| body["spec"] == wanted));
    }

    #[tokio::test]
    async fn guest_egress_refuses_to_adopt_even_when_the_spec_already_matches() {
        let current_owner = owner("sandbox-a", "uid-a");
        let foreign_owner = owner("sandbox-b", "uid-b");
        let old_owner = owner("sandbox-a", "old-uid");
        for references in [
            json!([foreign_owner]),
            json!([old_owner]),
            Value::Null,
            json!([current_owner, old_owner]),
        ] {
            let mut existing = stored_policy(&current_owner, "31", policy_spec("sandbox-a", &[]));
            existing["metadata"]["ownerReferences"] = references;
            let (driver, steps, bodies) = scripted_driver(
                KubernetesComputeConfig::default(),
                vec![
                    not_found(POLICY_A),
                    conflict(Method::POST, POLICIES),
                    respond(Method::GET, POLICY_A, existing),
                ],
            );
            let error = ensure(&driver, "sandbox-a", current_owner.clone(), &addresses(&[]))
                .await
                .unwrap_err();
            assert!(
                matches!(error, KubernetesDriverError::Precondition(message) if message.contains("UID uid-a"))
            );
            assert!(steps.lock().unwrap().is_empty());
            assert_eq!(bodies.lock().unwrap().len(), 1);
        }
    }
}
