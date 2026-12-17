package cfgform

import (
	"strings"
	"testing"
)

func TestFixComments(t *testing.T) {
	bad := "[rbl]\nenabled = false\n\n" + dyndnsComment + "[distributed]\n# Attacks on accounts\n" +
		"# line (SSH, Dovecot, Postfix, Exim, the FTP servers, Plesk, Webmin).\nfailures = true\n\n" +
		"[dyndns]\ninterval = \"10m\"\n"
	out, done := FixComments(bad)
	if len(done) != 2 {
		t.Fatalf("fixes: %v", done)
	}
	want := "[rbl]\nenabled = false\n\n[distributed]\n# Attacks on accounts\n" +
		"# line (SSH, Dovecot, Postfix, Exim, Axigen, the FTP servers, cPanel,\n# DirectAdmin, Webmin).\nfailures = true\n\n" +
		dyndnsComment + "[dyndns]\ninterval = \"10m\"\n"
	if out != want {
		t.Fatalf("got:\n%s", out)
	}
	if again, d := FixComments(out); again != out || len(d) != 0 {
		t.Fatalf("not idempotent: %v", d)
	}
	// a file without the misplaced block keeps its [dyndns] as it is
	good := "[distributed]\nfailures = true\n\n[dyndns]\ninterval = \"10m\"\n"
	if out, d := FixComments(good); out != good || len(d) != 0 {
		t.Fatalf("changed a good file: %v\n%s", d, out)
	}
	if strings.Count(sample(t), "Allow by host name") != 1 {
		t.Fatal("the shipped file must have the comment once")
	}
}
