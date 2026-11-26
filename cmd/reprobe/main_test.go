package main

import "testing"

func TestRemoteBuildersMustBeDistinctSSHHosts(t *testing.T) {
	if err := validateRemoteBuilders([]string{"ssh://a@host-a x86_64-linux - 1 1 -", "ssh://b@host-b x86_64-linux - 1 1 -"}); err != nil {
		t.Fatal(err)
	}
	if err := validateRemoteBuilders([]string{"ssh://a@host-a x86_64-linux - 1 1 -", "ssh://b@host-a aarch64-linux - 1 1 -"}); err == nil {
		t.Fatal("duplicate hosts should be rejected")
	}
	if err := validateRemoteBuilders([]string{"host-a"}); err == nil {
		t.Fatal("non-SSH builder should be rejected")
	}
}
