package gitmirror

import (
	"context"
	"strings"
	"testing"

	"gitslice.io/gitslice/internal/storage"
)

func TestPrivateMirrorOrigins(t *testing.T) {
	origins, err := ParseOrigins([]string{"127.0.0.1", "https://[::1]:8443", "http://localhost:3102"})
	if err != nil {
		t.Fatal(err)
	}
	r := &Runner{PrivateOrigins: origins}
	for _, tt := range []struct {
		url         string
		want, plain bool
	}{
		{"https://127.0.0.1/team/repo.git", true, false},
		{"https://127.0.0.1:443/team/repo.git", true, false},
		{"https://[::1]:8443/git", true, false},
		{"http://localhost:3102/team/repo.git", true, true},
		{"http://127.0.0.1/team/repo.git", false, false},
		{"http://localhost/team/repo.git", false, false},
		{"https://127.0.0.1:444/team/repo.git", false, false},
		{"https://[::1]/git", false, false},
		{"http://localhost.example.org:3102/team/repo.git", false, false},
		{"http://user@localhost:3102/repo", false, false},
		{"file:///tmp/repo", false, false},
		{"/tmp/repo", false, false},
	} {
		t.Run(tt.url, func(t *testing.T) {
			raw, err := r.ValidateURL(tt.url)
			if err != nil {
				if tt.want {
					t.Fatal(err)
				}
				return
			}
			target, err := r.buildTarget(context.Background(), nil, &storage.GitMirror{URL: raw})
			if (err == nil) != tt.want {
				t.Fatalf("buildTarget: %v", err)
			}
			if tt.want && (target.AllowHTTP != tt.plain || target.AllowLocal || target.Resolve == "") {
				t.Errorf("wrong transport: %+v", target)
			}
		})
	}
	r.PrivateOrigins = nil
	if _, err := r.buildTarget(context.Background(), nil, &storage.GitMirror{URL: "http://localhost:3102/repo"}); err == nil {
		t.Error("stored HTTP mirror survived allowlist removal")
	}
}

func TestPrivateOriginDoesNotAllowMetadata(t *testing.T) {
	origins, err := ParseOrigins([]string{"http://169.254.169.254"})
	if err != nil {
		t.Fatal(err)
	}
	r := &Runner{PrivateOrigins: origins}
	if _, err := r.buildTarget(context.Background(), nil, &storage.GitMirror{URL: "http://169.254.169.254/latest"}); err == nil {
		t.Fatal("origin allowlist bypassed the metadata address block")
	}
}

func TestParseOriginsRejectsMalformedEntries(t *testing.T) {
	for _, entry := range strings.Fields("ftp://repo.internal https://user@repo.internal *.internal repo.internal/repo repo.internal?token=a repo.internal:70000 https://") {
		if _, err := ParseOrigins([]string{entry}); err == nil {
			t.Errorf("accepted %q", entry)
		}
	}
}
