package webui

import (
	"net/http"
	"strings"
	"testing"

	"github.com/nizartuanku/auditlight/internal/license"
)

// A name without an address used to come back "processed", 0 findings, every
// check "ok": a clean result for a host nobody looked at.
func TestTargetWithoutAddressIsNotAssessed(t *testing.T) {
	h := newHarness(t, license.TierPro)
	bad := "no-such-host.invalid"
	targets := []string{h.target.URL, bad}
	code, body := h.post(t, "/api/jobs", map[string]any{
		"profile": "web", "operator": "Tester",
		"targets": targets, "confirm": targets, "confirmed": true,
	})
	if code != http.StatusAccepted {
		t.Fatalf("create job: %d %v", code, body)
	}
	id := body["id"].(string)
	job := h.waitForJob(t, id)
	if job["state"] != "completed" {
		t.Fatalf("state = %v", job["state"])
	}
	for _, x := range job["targets"].([]any) {
		tg := x.(map[string]any)
		processed, reason := tg["processed"].(bool), ""
		if s, ok := tg["reason"].(string); ok {
			reason = s
		}
		if tg["target"] == bad && (processed || !strings.Contains(reason, bad)) {
			t.Errorf("unresolvable target: processed=%v reason=%q", processed, reason)
		}
		if tg["target"] == h.target.URL && (!processed || reason != "") {
			t.Errorf("reachable target: processed=%v reason=%q", processed, reason)
		}
	}
	for _, x := range job["adapters"].([]any) {
		a := x.(map[string]any)
		if why, _ := a["reason"].(string); strings.Contains(why, bad) && a["skipped"] != true {
			t.Errorf("check %v ran against a target without an address: %q", a["name"], why)
		}
	}
	for _, kind := range []string{"process", "assessment"} {
		_, raw := h.get(t, "/api/jobs/"+id+"/report/"+kind)
		if s := string(raw); !strings.Contains(s, bad) || !strings.Contains(s, "has no address in DNS") && !strings.Contains(s, "could not be looked up") {
			t.Errorf("%s report does not say why %s was not assessed", kind, bad)
		}
	}
}

func TestTargetThatAnswersNothingSaysSo(t *testing.T) {
	h := newHarness(t, license.TierPro)
	targets := []string{"http://127.0.0.1:9"}
	_, body := h.post(t, "/api/jobs", map[string]any{
		"profile": "web", "operator": "Tester",
		"targets": targets, "confirm": targets, "confirmed": true,
	})
	job := h.waitForJob(t, body["id"].(string))
	tg := job["targets"].([]any)[0].(map[string]any)
	if why, _ := tg["reason"].(string); tg["findings"].(float64) == 0 && !strings.Contains(why, "nothing answered") {
		t.Errorf("target = %v", tg)
	}
}
