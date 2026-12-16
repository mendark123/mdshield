package central

import (
	"strings"
	"testing"
)

func TestSharedExceptions(t *testing.T) {
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st.PutGroup(Group{Name: "HostAR"})
	st.PutGroup(Group{Name: "Ext"})
	st.mu.Lock()
	st.nodes["a"] = &Node{ID: "a", Name: "srv1", Group: "HostAR"}
	st.nodes["b"] = &Node{ID: "b", Name: "srv2", Group: "HostAR"}
	st.nodes["c"] = &Node{ID: "c", Name: "ns2", Group: "Ext"}
	st.mu.Unlock()
	if err := st.AddShared(SharedEntry{List: "allow", IP: "192.168.90.0/24", Comment: "vpn", By: "admin"}); err != nil {
		t.Fatal(err)
	}
	id := st.Shared()[0].ID
	node := func(id string) Node { n, _ := st.Node(id); return n }
	has := func(id string) bool { return strings.Contains(st.SharedFor(node(id)).Allow, "192.168.90.0/24") }
	if !has("a") || !has("b") || !has("c") {
		t.Fatal("all servers should have it")
	}
	before := st.SharedFor(node("a")).Version

	// all servers, except ns2 (and an unknown id, dropped)
	e, err := st.UpdateShared(id, "", "vpn", []string{"c", "zz", "c"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(e.Exclude, ",") != "c" || e.Comment != "vpn" {
		t.Fatalf("entry %+v", e)
	}
	if !has("a") || !has("b") || has("c") {
		t.Fatal("ns2 should be excluded")
	}
	if st.SharedFor(node("a")).Version != before {
		t.Fatal("servers whose list did not change must keep their version")
	}

	if e, _ := st.UpdateShared(id, "", "vpn # office", []string{"c"}); e.Comment != "vpn office" {
		t.Fatalf("comment %q", e.Comment)
	}

	// group HostAR, except srv2
	if _, err := st.UpdateShared(id, "HostAR", "vpn", []string{"b"}); err != nil {
		t.Fatal(err)
	}
	if !has("a") || has("b") || has("c") {
		t.Fatal("only srv1 should have it")
	}
	if _, err := st.UpdateShared(id, "Nope", "", nil); err == nil {
		t.Fatal("unknown group accepted")
	}
	// a second entry with the same address and scope cannot be made by editing
	st.AddShared(SharedEntry{List: "allow", IP: "192.168.90.0/24", Scope: "Ext", By: "admin"})
	if _, err := st.UpdateShared(id, "Ext", "", nil); err == nil {
		t.Fatal("duplicate accepted")
	}
	// survives a reload
	st2, _ := OpenStore(st.dir)
	for _, x := range st2.Shared() {
		if x.ID == id && (x.Scope != "HostAR" || strings.Join(x.Exclude, ",") != "b") {
			t.Fatalf("not saved: %+v", x)
		}
	}
}
