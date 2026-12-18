package cfgform

import (
	"os"
	"strings"
	"testing"

	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/toml"
)

func TestMergeFromV010(t *testing.T) {
	old, err := os.ReadFile("testdata/v0.1.0.toml")
	if err != nil {
		t.Fatal(err)
	}
	// a server that changed some values and wrote its own comment
	user := strings.Replace(string(old), `tcp_in = ["22", "80", "443"]`, `tcp_in = ["22", "2222", "8080"]  # my ports`, 1)
	user = strings.Replace(user, "syn_flood       = false", "syn_flood       = true", 1)
	def := sample(t)

	out, added, err := Merge(user, def)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(added, " ") != "protection.lists_new_only ban.perm_expire ban.port_only integrity.report_updates "+
		"load.enabled load.average load.level load.interval load.skip rbl.enabled rbl.interval rbl.addresses rbl.lists weblogs.files "+
		"distributed.failures distributed.logins distributed.addresses distributed.window distributed.ban "+
		"distributed.ignore_users distributed.alert dyndns.interval dyndns.ignore paths.dyndns_list" {
		t.Fatalf("added %v", added)
	}
	for _, want := range []string{
		`tcp_in = ["22", "2222", "8080"]  # my ports`,
		"syn_flood       = true",
		"syn_flood_burst = 150\n\n# Check blocklists and countries only for the first packet",
		"# apply to every packet.\nlists_new_only  = false\n\n# Maximum concurrent connections",
		"# addresses you blocked yourself never do.\nperm_expire = \"0\"\n",
		"[load]\nenabled  = true", // a new section comes whole, with its comments
		"[rbl]\nenabled   = false",
		"# add yourself still block every port.\nport_only = false\n",
		"[dyndns]\ninterval = \"10m\"",
		"blocklists  = \"/etc/mdshield/blocklists.toml\"\ndyndns_list = \"/etc/mdshield/dyndns.list\"",
		"# cyberpanel | cwp | interworx | hestia. Panel-specific", // comments of existing settings are not touched
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	// only lines were added
	if strings.Count(out, "\n")-strings.Count(user, "\n") != 103 { // lists_new_only, perm_expire, port_only, report_updates, [load], [rbl], [weblogs], [distributed], [dyndns], dyndns_list, with their comments
		t.Errorf("added %d lines", strings.Count(out, "\n")-strings.Count(user, "\n"))
	}
	c := config.Default()
	if err := toml.Unmarshal([]byte(out), c); err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	// a second run adds nothing
	again, added2, err := Merge(out, def)
	if err != nil || len(added2) != 0 || again != out {
		t.Fatalf("not idempotent: %v %v", added2, err)
	}
}

func TestMergeKeepsCommentedOut(t *testing.T) {
	user := "[general]\ntesting = true\n\n[protection]\nsyn_flood = false\n#lists_new_only = true\n"
	def := "[general]\ntesting = true\n# the timeout\ntesting_timeout = \"5m\"\n\n[protection]\nsyn_flood = false\n\n# new\nlists_new_only = false\n"
	out, added, err := Merge(user, def)
	if err != nil {
		t.Fatal(err)
	}
	if len(added) != 1 || added[0] != "general.testing_timeout" {
		t.Fatalf("%v", added)
	}
	want := "[general]\ntesting = true\n# the timeout\ntesting_timeout = \"5m\"\n\n[protection]\nsyn_flood = false\n#lists_new_only = true\n"
	if out != want {
		t.Fatalf("got\n%s", out)
	}
}

func TestMergeNewSectionAndOrder(t *testing.T) {
	user := "[a]\nx = 1\n\n[[a.sub]]\nport = 1\n"
	def := "[a]\nx = 1\n# y and z\ny = 2\nz = 3\n\n# section b\n[b]\n# k\nk = \"v\"\nl = true\n"
	out, added, err := Merge(user, def)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(added, ",") != "a.y,a.z,b.k,b.l" {
		t.Fatalf("%v", added)
	}
	want := "[a]\nx = 1\n# y and z\ny = 2\nz = 3\n\n[[a.sub]]\nport = 1\n\n# section b\n[b]\n# k\nk = \"v\"\nl = true\n"
	if out != want {
		t.Fatalf("got\n%q", out)
	}
	if _, err := toml.Parse([]byte(out)); err != nil {
		t.Fatal(err)
	}
}

func TestMergeFirstKeyMissing(t *testing.T) {
	user := "[a]\ny = 2\n"
	def := "[a]\n# x first\nx = 1\ny = 2\n"
	out, _, err := Merge(user, def)
	if err != nil {
		t.Fatal(err)
	}
	if out != "[a]\n# x first\nx = 1\ny = 2\n" {
		t.Fatalf("%q", out)
	}
}

func TestMergeBadFile(t *testing.T) {
	if _, _, err := Merge("[a\nx=", sample(t)); err == nil {
		t.Fatal("no error")
	}
}
