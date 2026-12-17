package cfgform

import "strings"

// commentFix repairs a comment that an earlier version wrote in the wrong
// place. Only the exact text it wrote is changed; files edited by hand
// stay as they are.
type commentFix struct {
	what     string
	old, new string
}

// 0.5.19 put the [dyndns] explanation above [distributed], and named
// Plesk among the services with accounts.
const dyndnsComment = `# Allow by host name (CSF DYNDNS), for connections whose address changes:
# a home line with a dynamic DNS name such as home.ddns.net. The names live
# in paths.dyndns_list, one per line; add them with
#   mdshield dyndns add home.ddns.net "my home"
# or on the Allowed page of the web interface. Every interval the names are
# looked up again and the firewall follows the new address. If a lookup
# fails, the previous address stays allowed. "0" turns this off.
`

var commentFixes = []commentFix{
	{"the [dyndns] comment moved from above [distributed]",
		dyndnsComment + "[distributed]\n", "[distributed]\n"},
	{"", "\n[dyndns]\ninterval", "\n" + dyndnsComment + "[dyndns]\ninterval"},
	{"the services of [distributed] corrected",
		"# line (SSH, Dovecot, Postfix, Exim, the FTP servers, Plesk, Webmin).\n",
		"# line (SSH, Dovecot, Postfix, Exim, Axigen, the FTP servers, cPanel,\n# DirectAdmin, Webmin).\n"},
}

// FixComments repairs comments misplaced by earlier versions and says
// what it changed.
func FixComments(text string) (string, []string) {
	var done []string
	for i := 0; i < len(commentFixes); i++ {
		f := commentFixes[i]
		if strings.Count(text, f.old) != 1 {
			if f.what != "" && i+1 < len(commentFixes) && commentFixes[i+1].what == "" {
				i++ // its second half only goes with it
			}
			continue
		}
		text = strings.Replace(text, f.old, f.new, 1)
		if f.what != "" {
			done = append(done, f.what)
		}
	}
	return text, done
}
