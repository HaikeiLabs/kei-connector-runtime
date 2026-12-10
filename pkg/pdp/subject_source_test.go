package pdp

import "testing"

// TestSubjectSourceFor pins how each session binding is named on audit
// records (catalog audit_records.subject_source, migration 217). Governed
// human DAU counts cli and linked_identity as verified invokers and never
// installation_owner, so a wrong mapping changes the launch KPI.
func TestSubjectSourceFor(t *testing.T) {
	cases := []struct {
		name string
		sub  Subject
		want string
	}{
		{"kei login", Subject{UserID: "u1", Source: "cli", Status: StatusLinked}, SubjectSourceCLI},
		{"open webui linked identity", Subject{UserID: "u1", Source: "openwebui", ExternalID: "ow-1", Status: StatusLinked}, SubjectSourceLinkedIdentity},
		{"chat linked identity", Subject{UserID: "u1", Source: "discord", ExternalID: "d-1", Status: StatusLinked}, SubjectSourceLinkedIdentity},
		{"pinned installation owner", Subject{UserID: "u1", Source: "installation_owner", ExternalID: "u1", Status: StatusLinked}, SubjectSourceInstallationOwner},
		{"service principal", Subject{UserID: "sp1", SubjectKind: "service_principal", Source: "cli", Status: StatusLinked}, SubjectSourceServicePrincipal},
		{"no user", Subject{Status: StatusUnlinked}, ""},
		{"user without a source", Subject{UserID: "u1"}, ""},
		{"source not linked", Subject{UserID: "u1", Source: "discord", Status: Status("pending")}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SubjectSourceFor(tc.sub); got != tc.want {
				t.Fatalf("SubjectSourceFor(%+v) = %q, want %q", tc.sub, got, tc.want)
			}
		})
	}
}
