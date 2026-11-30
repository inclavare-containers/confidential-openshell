package policy_test

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/storage/inmem"
)

func TestPeerPodHintWithoutWorkspace(t *testing.T) {
	extension, err := os.ReadFile("../../deployment/policy/agent-policy-workload.rego")
	if err != nil {
		t.Fatal(err)
	}
	// genpolicy emits policy_data as a literal and the workspace table is absent.
	module := "package agent_policy\npolicy_data := {\"containers\": []}\n" + string(extension)
	ctx := context.Background()
	query, err := rego.New(
		rego.Query(`data.agent_policy.allow_anno_key_value(input.key, input.value, {"OCI": {"Annotations": {"io.kubernetes.cri.container-name": "agent"}}})`),
		rego.Module("policy.rego", module),
	).PrepareForEval(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		key, value string
		allowed    bool
	}{
		{"io.confidentialcontainers.org.peerpodvolumes.target_path", "/kubelet/mount", true},
		{"io.confidentialcontainers.org.cloud_volumes", `{"vol-0":{"mount_point":"/sandbox","disk_id":"d-workspace"}}`, false},
	} {
		result, err := query.Eval(ctx, rego.EvalInput(map[string]string{"key": tc.key, "value": tc.value}))
		if err != nil || result.Allowed() != tc.allowed {
			t.Fatalf("%s: allowed=%v, want %v, error=%v", tc.key, result.Allowed(), tc.allowed, err)
		}
	}
}

func TestWorkspaceMountsUseReleasedKataRules(t *testing.T) {
	stock, err := os.ReadFile("../../artifacts/cache/kata-policy/rules.rego")
	if err != nil {
		t.Fatal(err)
	}
	extension, err := os.ReadFile("../../deployment/policy/agent-policy-workload.rego")
	if err != nil {
		t.Fatal(err)
	}
	data := map[string]any{"common": map[string]any{"sfprefix": "/shared/", "cpath": "/run/kata-containers"},
		"workspace_mounts": map[string]any{"agent": map[string]any{"/sandbox": "d-workspace"}, "workspace-init": map[string]any{"/init": "d-workspace"}}}
	ctx := context.Background()
	query, err := rego.New(rego.Query(`data.agent_policy.allow_anno(input.container,input.oci); data.agent_policy.check_mount(input.expected,input.mount,"bundle","sandbox")`),
		rego.Module("policy.rego", string(stock)+"\n"+string(extension)+"\npolicy_data := data.generated"), rego.Store(inmem.NewFromObject(map[string]any{"generated": data}))).PrepareForEval(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const hint = "io.confidentialcontainers.org.peerpodvolumes.target_path"
	for _, tc := range []struct {
		name, container, destination, disk, source, mode, hintKey string
		allowed                                                   bool
	}{
		{"workload", "agent", "/sandbox", "d-workspace", "/run/cloud-volumes/d-workspace", "rw", hint, true},
		{"init container", "workspace-init", "/init", "d-workspace", "/run/cloud-volumes/d-workspace", "rw", hint, true},
		{"other disk", "agent", "/sandbox", "d-other", "/run/cloud-volumes/d-other", "rw", hint, false},
		{"other source", "agent", "/sandbox", "d-workspace", "/shared/sandbox", "rw", hint, false},
		{"other destination", "agent", "/elsewhere", "d-workspace", "/run/cloud-volumes/d-workspace", "rw", hint, false},
		{"other container", "other", "/sandbox", "d-workspace", "/run/cloud-volumes/d-workspace", "rw", hint, false},
		{"mount options", "agent", "/sandbox", "d-workspace", "/run/cloud-volumes/d-workspace", "ro", hint, false},
		{"other hint", "agent", "/sandbox", "d-workspace", "/run/cloud-volumes/d-workspace", "rw", hint + "_extra", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			encoded, err := json.Marshal(map[string]any{"vol-0": map[string]string{"mount_point": tc.destination, "disk_id": tc.disk}})
			if err != nil {
				t.Fatal(err)
			}
			input := map[string]any{"container": map[string]any{"OCI": map[string]any{"Annotations": map[string]string{"io.kubernetes.cri.container-name": tc.container}}},
				"oci":      map[string]any{"Annotations": map[string]string{"io.confidentialcontainers.org.cloud_volumes": string(encoded), tc.hintKey: "/kubelet/pods/workload/volumes/kubernetes.io~csi/pvc/mount"}},
				"expected": map[string]any{"source": "^/run/cloud-volumes/d-workspace$", "destination": tc.destination, "type_": "bind", "options": []string{"rbind", "rprivate", "rw"}},
				"mount":    map[string]any{"source": tc.source, "destination": tc.destination, "type_": "bind", "options": []string{"rbind", "rprivate", tc.mode}}}
			result, err := query.Eval(ctx, rego.EvalInput(input))
			if err != nil || (len(result) > 0) != tc.allowed {
				t.Fatalf("result=%v want allowed=%v error=%v", result, tc.allowed, err)
			}
		})
	}
}
