package gateway

import (
	"reflect"
	"strings"
	"testing"
)

func TestSimpleArgv(t *testing.T) {
	simple := map[string][]string{
		"xcrun simctl list":                                        {"xcrun", "simctl", "list"},
		"  xcrun   simctl\tlist  ":                                 {"xcrun", "simctl", "list"},
		"/usr/bin/xcrun simctl boot 'iPhone 17'":                   {"/usr/bin/xcrun", "simctl", "boot", "iPhone 17"},
		"xcodebuild -scheme App -derivedDataPath /Users/p7/s/1/dd": {"xcodebuild", "-scheme", "App", "-derivedDataPath", "/Users/p7/s/1/dd"},
		"echo a'b c'd":                                             {"echo", "ab cd"},
		"echo ''":                                                  {"echo", ""},
		"env-tool FOO=bar":                                         {"env-tool", "FOO=bar"},
		"git -c user.name=x log --format=%H":                       {"git", "-c", "user.name=x", "log", "--format=%H"},
		"echo 'a;b|c$d`e\"f(g)*?[h]{i}~j#k&l<m>n'":                 {"echo", "a;b|c$d`e\"f(g)*?[h]{i}~j#k&l<m>n"},
		"ls café": nil, // not simple: non-ASCII bare character
	}
	for command, want := range simple {
		got, ok := simpleArgv(command)
		if want == nil {
			if ok {
				t.Errorf("%q: want not simple, got %q", command, got)
			}
			continue
		}
		if !ok || !reflect.DeepEqual(got, want) {
			t.Errorf("%q: got %q ok=%v, want %q", command, got, ok, want)
		}
	}
	for _, command := range []string{
		"", " ", "\t",
		"xcrun simctl list; id",
		"xcrun simctl list && id",
		"xcrun simctl list || id",
		"xcrun simctl list | sh",
		"xcrun simctl list &",
		"xcrun simctl list\nid",
		"xcrun simctl list\r",
		"echo $(id)", "echo `id`", "echo $HOME", "echo ${HOME}",
		"echo > /tmp/x", "echo < /tmp/x", "echo 2>&1",
		"echo \"a\"", "echo a\\ b", "echo \\;",
		"echo ~", "echo ~root/x", "echo *", "echo ?", "echo [a]", "echo {a,b}", "echo a#b", "echo !x", "echo ^x",
		"echo (a)", "(echo a)", "echo 'unterminated", "echo 'it''s'x'",
		"FOO=bar xcrun simctl list", "=ls", "echo =ls", "%1", "echo %1",
		"echo 'a\\b'", "echo 'a!b'", "echo 'a\nb'", "echo 'a\x00b'", "echo 'a\x7fb'", "echo a\x00b",
		"echo \xff", "echo '\xff'",
		strings.Repeat("a ", maxSSHCommand),
	} {
		if got, ok := simpleArgv(command); ok {
			t.Errorf("%q: want not simple, got %q", command, got)
		}
	}
}
