package store

import "testing"

func TestFeedMatchScope(t *testing.T) {
	for url, want := range map[string]string{
		"https://lists.blocklist.de/lists/all.txt":                             "source",
		"https://lists.blocklist.de/lists/ssh.txt":                             "source",
		"http://cinsscore.com/list/ci-badguys.txt":                             "source",
		"https://feodotracker.abuse.ch/downloads/ipblocklist.csv":              "any",
		"https://reputation.alienvault.com/reputation.data":                    "any",
		"https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt": "any",
		"https://evil.example/blocklist.de.txt":                                "any", // パスに名前があるだけでは狭めない
		"::not a url":                                                          "any",
	} {
		if got := FeedMatchScope(url); got != want {
			t.Errorf("FeedMatchScope(%q) = %q, want %q", url, got, want)
		}
	}
}
