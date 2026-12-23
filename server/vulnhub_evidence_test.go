package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/client/vulnhub"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

// --- fakes (no PostgreSQL, no network) ---

type fakeVulnhubEvidenceAPI struct {
	calls []string

	listProject string
	listFilter  vulnhub.ListEvidencesFilter
	listResult  *vulnhub.EvidenceList
	listErr     error

	getID       string
	getErr      error
	getOverride *vulnhub.EvidenceDetail
	evidences   map[string]*vulnhub.EvidenceDetail

	vulnID      string
	vulnList    *vulnhub.EvidenceList
	vulnListErr error

	targetType string
	targetID   string
	targets    map[string]*vulnhub.EvidenceTarget
	targetErr  error

	uploads       []vulnhub.EvidenceUpload
	uploadProject string
	uploadErr     error
	failUploadAt  int // 1-based upload attempt that fails; 0 with uploadErr => always fail

	signedReq vulnhub.SignedEvidenceURLInput
	signedRes *vulnhub.SignedEvidenceURLResult
	signedErr error

	attachType   string
	attachTarget string
	attachIn     vulnhub.AttachEvidenceInput
	attachRes    json.RawMessage
	attachErr    error

	updateID  string
	updateIn  vulnhub.UpdateEvidenceInput
	updateRes *vulnhub.EvidenceDetail
	updateErr error
}

func newFakeVulnhubEvidenceAPI() *fakeVulnhubEvidenceAPI {
	return &fakeVulnhubEvidenceAPI{
		evidences: map[string]*vulnhub.EvidenceDetail{},
		targets:   map[string]*vulnhub.EvidenceTarget{},
	}
}

func (f *fakeVulnhubEvidenceAPI) seedEvidence(id, projectID string) *vulnhub.EvidenceDetail {
	caption := "captions/" + id
	ev := &vulnhub.EvidenceDetail{
		ID: id, ProjectID: projectID, Kind: "screenshot", Filename: id + ".png", MIME: "image/png",
		Size: 3, Caption: &caption, SHA256: "sha-" + id,
		URL: "/uploads/o1/" + projectID + "/ab/" + id + ".png", CreatedAt: "2026-12-23T12:00:00.000Z",
	}
	f.evidences[id] = ev
	return ev
}

func (f *fakeVulnhubEvidenceAPI) seedTarget(targetType, id, projectID string) {
	f.targets[targetType+":"+id] = &vulnhub.EvidenceTarget{ID: id, ProjectID: projectID}
}

func (f *fakeVulnhubEvidenceAPI) record(call string) {
	f.calls = append(f.calls, call)
}

func (f *fakeVulnhubEvidenceAPI) callsWithPrefix(prefix string) int {
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func (f *fakeVulnhubEvidenceAPI) ListEvidences(_ context.Context, projectID string, filter vulnhub.ListEvidencesFilter) (*vulnhub.EvidenceList, error) {
	f.record("ListEvidences:" + projectID)
	f.listProject, f.listFilter = projectID, filter
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.listResult, nil
}

func (f *fakeVulnhubEvidenceAPI) GetEvidence(_ context.Context, evidenceID string) (*vulnhub.EvidenceDetail, error) {
	f.record("GetEvidence:" + evidenceID)
	f.getID = evidenceID
	if f.getErr != nil {
		return nil, f.getErr
	}
	if f.getOverride != nil {
		cp := *f.getOverride
		return &cp, nil
	}
	ev, ok := f.evidences[evidenceID]
	if !ok {
		return nil, &vulnhub.APIError{Status: http.StatusNotFound, Code: "EVIDENCE_NOT_FOUND", Message: "证据不存在"}
	}
	cp := *ev
	return &cp, nil
}

func (f *fakeVulnhubEvidenceAPI) ListVulnEvidences(_ context.Context, vulnID string) (*vulnhub.EvidenceList, error) {
	f.record("ListVulnEvidences:" + vulnID)
	f.vulnID = vulnID
	if f.vulnListErr != nil {
		return nil, f.vulnListErr
	}
	return f.vulnList, nil
}

func (f *fakeVulnhubEvidenceAPI) SignedEvidenceURLs(_ context.Context, in vulnhub.SignedEvidenceURLInput) (*vulnhub.SignedEvidenceURLResult, error) {
	f.record("SignedEvidenceURLs")
	f.signedReq = in
	if f.signedErr != nil {
		return nil, f.signedErr
	}
	return f.signedRes, nil
}

func (f *fakeVulnhubEvidenceAPI) AttachEvidence(_ context.Context, targetType, targetID string, in vulnhub.AttachEvidenceInput) (json.RawMessage, error) {
	f.record("AttachEvidence:" + targetType + ":" + targetID)
	f.attachType, f.attachTarget, f.attachIn = targetType, targetID, in
	if f.attachErr != nil {
		return nil, f.attachErr
	}
	return f.attachRes, nil
}

func (f *fakeVulnhubEvidenceAPI) UpdateEvidence(_ context.Context, evidenceID string, in vulnhub.UpdateEvidenceInput) (*vulnhub.EvidenceDetail, error) {
	f.record("UpdateEvidence:" + evidenceID)
	f.updateID, f.updateIn = evidenceID, in
	if f.updateErr != nil {
		return nil, f.updateErr
	}
	if f.updateRes != nil {
		cp := *f.updateRes
		return &cp, nil
	}
	ev, ok := f.evidences[evidenceID]
	if !ok {
		return nil, &vulnhub.APIError{Status: http.StatusNotFound, Code: "EVIDENCE_NOT_FOUND", Message: "证据不存在"}
	}
	cp := *ev
	if in.Caption != nil {
		c := *in.Caption
		cp.Caption = &c
	}
	f.evidences[evidenceID] = &cp
	out := cp
	return &out, nil
}

func (f *fakeVulnhubEvidenceAPI) GetEvidenceTarget(_ context.Context, targetType, targetID string) (*vulnhub.EvidenceTarget, error) {
	f.record("GetEvidenceTarget:" + targetType + ":" + targetID)
	f.targetType, f.targetID = targetType, targetID
	if f.targetErr != nil {
		return nil, f.targetErr
	}
	t, ok := f.targets[targetType+":"+targetID]
	if !ok {
		// The platform's NotFoundException carries no custom code, so the
		// evidence layer supplies the VULN_NOT_FOUND / CHAIN_NOT_FOUND fallback.
		return nil, &vulnhub.APIError{Status: http.StatusNotFound, Message: "目标不存在"}
	}
	cp := *t
	return &cp, nil
}

func (f *fakeVulnhubEvidenceAPI) UploadEvidence(_ context.Context, projectID string, in vulnhub.EvidenceUpload, _ ...vulnhub.CallOption) (*vulnhub.Evidence, error) {
	f.record("UploadEvidence:" + projectID)
	attempt := len(f.uploads) + 1
	if f.uploadErr != nil && (f.failUploadAt == 0 || attempt == f.failUploadAt) {
		return nil, f.uploadErr
	}
	f.uploads = append(f.uploads, in)
	f.uploadProject = projectID
	id := fmt.Sprintf("ev%d", len(f.uploads))
	sum := sha256.Sum256(in.Content)
	sha := hex.EncodeToString(sum[:])
	caption := in.Caption
	f.evidences[id] = &vulnhub.EvidenceDetail{
		ID: id, ProjectID: projectID, Kind: in.Kind, Filename: in.Filename, MIME: in.MIME,
		Size: int64(len(in.Content)), Caption: &caption, SHA256: sha,
		URL: "/uploads/o1/" + projectID + "/ab/" + sha + ".png", CreatedAt: "2026-12-23T12:00:00.000Z",
	}
	return &vulnhub.Evidence{ID: id, SHA256: sha, Kind: in.Kind, Filename: in.Filename, ProjectID: projectID}, nil
}

type fakeVulnhubEvidenceLocal struct {
	calls  []string
	bodies map[string][]byte
	err    error
}

func (f *fakeVulnhubEvidenceLocal) TrafficBody(_ context.Context, findingID, bindingID int64, side string) ([]byte, error) {
	key := fmt.Sprintf("%d:%d:%s", findingID, bindingID, side)
	f.calls = append(f.calls, key)
	if f.err != nil {
		return nil, f.err
	}
	b, ok := f.bodies[key]
	if !ok {
		return nil, errVulnhubEvidenceLocalNotFound
	}
	return append([]byte(nil), b...), nil
}

func newTestVulnhubEvidenceService(api *fakeVulnhubEvidenceAPI, store *memVulnhubStore, cfg config.Vulnhub) *vulnhubEvidenceService {
	es := &vulnhubEvidenceService{
		cfg: cfg, api: api, store: store,
		build: func(context.Context, int64) (*vulnhub.FindingView, error) { return serverTestView(), nil },
		local: &fakeVulnhubEvidenceLocal{},
		now:   func() time.Time { return time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC) },
	}
	es.keyHash = vulnhubKeyHash(cfg.APIKey)
	return es
}

func asVulnhubEvidenceError(t *testing.T, err error) *vulnhubEvidenceError {
	t.Helper()
	var ee *vulnhubEvidenceError
	if !errors.As(err, &ee) {
		t.Fatalf("error type = %T (%v), want *vulnhubEvidenceError", err, err)
	}
	return ee
}

func evidenceFactoryFor(es *vulnhubEvidenceService) vulnhubEvidenceFactory {
	return func() (*vulnhubEvidenceService, error) { return es, nil }
}

func decodeVulnhubEvidenceTestJSON(t *testing.T, rec *httptest.ResponseRecorder, dst any) {
	t.Helper()
	if err := json.Unmarshal(rec.Body.Bytes(), dst); err != nil {
		t.Fatalf("decode response %q: %v", rec.Body.String(), err)
	}
}

func haltedEvidenceStore(es *vulnhubEvidenceService) *memVulnhubStore {
	store := newMemVulnhubStore()
	store.halt = &db.VulnhubHalt{Code: "ARTEX_KEY_REVOKED", Message: "revoked", At: time.Date(2026, 12, 23, 11, 0, 0, 0, time.UTC), KeyHash: es.keyHash}
	return store
}

// --- list / get / vuln list ---

func TestVulnhubEvidenceListProjectAllowlistAndDefaults(t *testing.T) {
	ctx := context.Background()
	api := newFakeVulnhubEvidenceAPI()
	api.listResult = &vulnhub.EvidenceList{
		Items: []vulnhub.EvidenceDetail{{ID: "e1", ProjectID: "p1", Filename: "a.png"}},
		Total: 1, Page: 1, PageSize: 50,
	}
	es := newTestVulnhubEvidenceService(api, newMemVulnhubStore(), testVulnhubConfig())

	list, projectID, err := es.List(ctx, vulnhubEvidenceListQuery{})
	if err != nil {
		t.Fatalf("List(default): %v", err)
	}
	if projectID != "p1" || api.listProject != "p1" || len(list.Items) != 1 || list.Total != 1 {
		t.Fatalf("project=%q api=%q list=%+v", projectID, api.listProject, list)
	}
	// Filter values are forwarded as given (pageSize clamping happens in parse).
	if _, _, err := es.List(ctx, vulnhubEvidenceListQuery{ProjectID: "p1", Page: 2, PageSize: 100, Kind: "http", Q: "login"}); err != nil {
		t.Fatalf("List(filtered): %v", err)
	}
	if api.listFilter.Page != 2 || api.listFilter.PageSize != 100 || api.listFilter.Kind != "http" || api.listFilter.Q != "login" {
		t.Fatalf("filter = %+v", api.listFilter)
	}

	// Denied project: 403, zero remote calls.
	before := len(api.calls)
	_, _, err = es.List(ctx, vulnhubEvidenceListQuery{ProjectID: "p2"})
	if ee := asVulnhubEvidenceError(t, err); ee.Status != http.StatusForbidden || ee.Code != "ARTEX_PROJECT_DENIED" {
		t.Fatalf("denied error = %+v", ee)
	}
	if len(api.calls) != before {
		t.Fatalf("denied project reached the platform: %v", api.calls[before:])
	}

	// Multiple allowed projects with no default => caller must pick one.
	cfg := testVulnhubConfig()
	cfg.ProjectIDs, cfg.DefaultProjectID = []string{"p1", "p3"}, ""
	es2 := newTestVulnhubEvidenceService(api, newMemVulnhubStore(), cfg)
	if _, _, err := es2.List(ctx, vulnhubEvidenceListQuery{}); asVulnhubEvidenceError(t, err).Code != "PROJECT_REQUIRED" {
		t.Fatalf("missing default should be PROJECT_REQUIRED: %v", err)
	}

	// Unconfigured => 503 with a stable code.
	cfg3 := testVulnhubConfig()
	cfg3.BaseURL, cfg3.APIKey = "", ""
	es3 := newTestVulnhubEvidenceService(api, newMemVulnhubStore(), cfg3)
	if ee := asVulnhubEvidenceError(t, func() error { _, _, e := es3.List(ctx, vulnhubEvidenceListQuery{}); return e }()); ee.Status != http.StatusServiceUnavailable || ee.Code != "VULNHUB_NOT_CONFIGURED" {
		t.Fatalf("unconfigured error = %+v", ee)
	}
}

func TestVulnhubEvidenceListRejectsCrossProjectItems(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		items []vulnhub.EvidenceDetail
	}{
		{"foreign project", []vulnhub.EvidenceDetail{{ID: "e1", ProjectID: "p2"}}},
		{"missing project", []vulnhub.EvidenceDetail{{ID: "e1"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := newFakeVulnhubEvidenceAPI()
			api.listResult = &vulnhub.EvidenceList{Items: tc.items, Total: len(tc.items), Page: 1, PageSize: 50}
			es := newTestVulnhubEvidenceService(api, newMemVulnhubStore(), testVulnhubConfig())
			_, _, err := es.List(ctx, vulnhubEvidenceListQuery{})
			if ee := asVulnhubEvidenceError(t, err); ee.Status != http.StatusBadGateway || ee.Code != "VULNHUB_INVALID_RESPONSE" {
				t.Fatalf("error = %+v", ee)
			}
		})
	}
}

func TestVulnhubEvidenceGetOwnershipAndMapping(t *testing.T) {
	ctx := context.Background()
	api := newFakeVulnhubEvidenceAPI()
	api.seedEvidence("e1", "p1")
	api.seedEvidence("e2", "p2")
	es := newTestVulnhubEvidenceService(api, newMemVulnhubStore(), testVulnhubConfig())

	ev, err := es.Get(ctx, " e1 ")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if ev.ID != "e1" || ev.ProjectID != "p1" || api.getID != "e1" {
		t.Fatalf("ev=%+v api saw %q", ev, api.getID)
	}

	if _, err := es.Get(ctx, "e2"); asVulnhubEvidenceError(t, err).Code != "ARTEX_PROJECT_DENIED" {
		t.Fatalf("foreign evidence must be denied: %v", err)
	}
	if _, err := es.Get(ctx, "missing"); asVulnhubEvidenceError(t, err).Code != "EVIDENCE_NOT_FOUND" {
		t.Fatalf("missing evidence: %v", err)
	}
	if _, err := es.Get(ctx, " "); asVulnhubEvidenceError(t, err).Status != http.StatusBadRequest {
		t.Fatalf("empty id must be 400: %v", err)
	}

	// Evidence view without projectId cannot be locally attributed => 502.
	api.getOverride = &vulnhub.EvidenceDetail{ID: "e9", Filename: "x.png"}
	if _, err := es.Get(ctx, "e9"); asVulnhubEvidenceError(t, err).Code != "VULNHUB_INVALID_RESPONSE" {
		t.Fatalf("missing projectId: %v", err)
	}
}

func TestVulnhubEvidenceListForVulnOwnership(t *testing.T) {
	ctx := context.Background()
	api := newFakeVulnhubEvidenceAPI()
	api.seedTarget("vuln", "v1", "p1")
	api.vulnList = &vulnhub.EvidenceList{Items: []vulnhub.EvidenceDetail{{ID: "e1", ProjectID: "p1"}}, Total: 1}
	es := newTestVulnhubEvidenceService(api, newMemVulnhubStore(), testVulnhubConfig())

	list, target, err := es.ListForVuln(ctx, "v1")
	if err != nil {
		t.Fatalf("ListForVuln: %v", err)
	}
	if target.ProjectID != "p1" || list.Total != 1 || len(list.Items) != 1 || api.vulnID != "v1" {
		t.Fatalf("target=%+v list=%+v api vuln=%q", target, list, api.vulnID)
	}
	if got := api.calls; len(got) != 2 || got[0] != "GetEvidenceTarget:vuln:v1" || got[1] != "ListVulnEvidences:v1" {
		t.Fatalf("call order = %v", got)
	}

	// Denied target project: zero list call.
	api.seedTarget("vuln", "v2", "p2")
	before := len(api.calls)
	listCallsBefore := api.callsWithPrefix("ListVulnEvidences")
	_, _, err = es.ListForVuln(ctx, "v2")
	if ee := asVulnhubEvidenceError(t, err); ee.Status != http.StatusForbidden || ee.Code != "ARTEX_PROJECT_DENIED" {
		t.Fatalf("denied target error = %+v", ee)
	}
	if api.callsWithPrefix("ListVulnEvidences") != listCallsBefore || len(api.calls) != before+1 {
		t.Fatalf("denied vuln list reached the platform: %v", api.calls[before:])
	}

	// Unknown target => 404 VULN_NOT_FOUND.
	if _, _, err := es.ListForVuln(ctx, "v404"); asVulnhubEvidenceError(t, err).Code != "VULN_NOT_FOUND" {
		t.Fatalf("missing target: %v", err)
	}

	// A returned item from another project is rejected.
	api.vulnList = &vulnhub.EvidenceList{Items: []vulnhub.EvidenceDetail{{ID: "e9", ProjectID: "p2"}}, Total: 1}
	if _, _, err := es.ListForVuln(ctx, "v1"); asVulnhubEvidenceError(t, err).Code != "VULNHUB_INVALID_RESPONSE" {
		t.Fatalf("foreign vuln evidence: %v", err)
	}
}

// --- upload: base64 ---

func TestVulnhubEvidenceUploadBase64AndInference(t *testing.T) {
	ctx := context.Background()
	api := newFakeVulnhubEvidenceAPI()
	es := newTestVulnhubEvidenceService(api, newMemVulnhubStore(), testVulnhubConfig())

	out, err := es.Upload(ctx, &vulnhubEvidenceUploadRequest{
		Filename: "shot.png", MIME: "image/png", Kind: "screenshot", Caption: "登录页 XSS",
		Base64: base64.StdEncoding.EncodeToString([]byte("png-bytes")),
	})
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	if out.Source != "base64" || out.ProjectID != "p1" || out.FindingID != 0 || len(out.Items) != 1 {
		t.Fatalf("outcome = %+v", out)
	}
	if len(api.uploads) != 1 || api.uploadProject != "p1" {
		t.Fatalf("uploads = %+v project=%q", api.uploads, api.uploadProject)
	}
	up := api.uploads[0]
	if string(up.Content) != "png-bytes" || up.Filename != "shot.png" || up.MIME != "image/png" || up.Kind != "screenshot" || up.Caption != "登录页 XSS" {
		t.Fatalf("upload = %+v", up)
	}
	if out.Items[0].ID != "ev1" || out.Items[0].ProjectID != "p1" || out.Items[0].Size != int64(len("png-bytes")) {
		t.Fatalf("detail = %+v", out.Items[0])
	}

	// Data URI + missing padding + whitespace; mime/kind inferred from the URI,
	// filename defaulted from the content hash.
	api2 := newFakeVulnhubEvidenceAPI()
	es2 := newTestVulnhubEvidenceService(api2, newMemVulnhubStore(), testVulnhubConfig())
	rawHello := base64.RawStdEncoding.EncodeToString([]byte("hello"))
	out2, err := es2.Upload(ctx, &vulnhubEvidenceUploadRequest{
		Base64: "data:text/plain;charset=utf-8;base64, " + rawHello[:2] + " " + rawHello[2:],
	})
	if err != nil {
		t.Fatalf("Upload(data URI): %v", err)
	}
	up2 := api2.uploads[0]
	if string(up2.Content) != "hello" || up2.MIME != "text/plain" || up2.Kind != "http" {
		t.Fatalf("data URI upload = %+v", up2)
	}
	sum := sha256.Sum256([]byte("hello"))
	wantName := "evidence-" + hex.EncodeToString(sum[:8]) + ".txt"
	if up2.Filename != wantName || out2.Items[0].Filename != wantName {
		t.Fatalf("default filename = %q, want %q", up2.Filename, wantName)
	}

	// Explicit kind wins; invalid kind / base64 / caption are rejected before any call.
	before := len(api.calls)
	for _, tc := range []struct {
		name string
		req  vulnhubEvidenceUploadRequest
		code string
	}{
		{"invalid kind", vulnhubEvidenceUploadRequest{Base64: "aGVsbG8=", Kind: "video"}, "EVIDENCE_KIND_INVALID"},
		{"invalid base64", vulnhubEvidenceUploadRequest{Base64: "not base64!!"}, "EVIDENCE_BASE64_INVALID"},
		{"bad base64 length", vulnhubEvidenceUploadRequest{Base64: "A"}, "EVIDENCE_BASE64_INVALID"},
		{"caption too long", vulnhubEvidenceUploadRequest{Base64: "aGVsbG8=", Caption: strings.Repeat("长", 501)}, "EVIDENCE_CAPTION_INVALID"},
		{"filename too long", vulnhubEvidenceUploadRequest{Base64: "aGVsbG8=", Filename: strings.Repeat("a", 256) + ".png"}, "EVIDENCE_FILENAME_INVALID"},
		{"source conflict", vulnhubEvidenceUploadRequest{Base64: "aGVsbG8=", FindingID: json.RawMessage("7")}, "EVIDENCE_SOURCE_CONFLICT"},
		{"no source", vulnhubEvidenceUploadRequest{}, "EVIDENCE_SOURCE_REQUIRED"},
		{"bad finding id", vulnhubEvidenceUploadRequest{FindingID: json.RawMessage(`"abc"`)}, "BAD_FINDING_ID"},
		{"bad evidence ref", vulnhubEvidenceUploadRequest{FindingID: json.RawMessage("7"), EvidenceRef: "wat:1"}, "EVIDENCE_REF_INVALID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := es.Upload(ctx, &tc.req)
			if ee := asVulnhubEvidenceError(t, err); ee.Code != tc.code {
				t.Fatalf("code = %q, want %q (err %v)", ee.Code, tc.code, err)
			}
		})
	}
	if len(api.calls) != before {
		t.Fatalf("invalid uploads reached the platform: %v", api.calls[before:])
	}

	// Denied project: 403, zero uploads.
	before = len(api.calls)
	_, err = es.Upload(ctx, &vulnhubEvidenceUploadRequest{ProjectID: "p2", Base64: "aGVsbG8=", Filename: "a.txt", MIME: "text/plain"})
	if ee := asVulnhubEvidenceError(t, err); ee.Status != http.StatusForbidden || ee.Code != "ARTEX_PROJECT_DENIED" {
		t.Fatalf("denied upload error = %+v", ee)
	}
	if len(api.calls) != before {
		t.Fatalf("denied upload reached the platform: %v", api.calls[before:])
	}

	// 15 MiB + 1 decoded byte is rejected locally with 413 EVIDENCE_TOO_LARGE.
	big := make([]byte, maxVulnhubEvidenceDecodedBytes+1)
	bigB64 := base64.StdEncoding.EncodeToString(big)
	before = len(api.calls)
	_, err = es.Upload(ctx, &vulnhubEvidenceUploadRequest{ProjectID: "p1", Base64: bigB64})
	ee := asVulnhubEvidenceError(t, err)
	if ee.Status != http.StatusRequestEntityTooLarge || ee.Code != "EVIDENCE_TOO_LARGE" {
		t.Fatalf("oversize error = %+v", ee)
	}
	var det struct {
		MaxBytes    int64 `json:"maxBytes"`
		ActualBytes int64 `json:"actualBytes"`
	}
	if json.Unmarshal([]byte(ee.Details), &det) != nil || det.MaxBytes != maxVulnhubEvidenceDecodedBytes || det.ActualBytes != maxVulnhubEvidenceDecodedBytes+1 {
		t.Fatalf("oversize details = %q", ee.Details)
	}
	if len(api.calls) != before {
		t.Fatalf("oversize upload reached the platform: %v", api.calls[before:])
	}
}

func TestVulnhubEvidenceUploadBase64ReadbackFallback(t *testing.T) {
	ctx := context.Background()
	api := newFakeVulnhubEvidenceAPI()
	es := newTestVulnhubEvidenceService(api, newMemVulnhubStore(), testVulnhubConfig())
	// The upload succeeds but the follow-up detail read fails; the response must
	// still fall back to the minimal SDK evidence instead of failing.
	api.getErr = errors.New("readback failed")
	out, err := es.Upload(ctx, &vulnhubEvidenceUploadRequest{Base64: "aGVsbG8=", Filename: "hello.txt", MIME: "text/plain", Kind: "http"})
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	if len(out.Items) != 1 || out.Items[0].ID != "ev1" || out.Items[0].Filename != "hello.txt" || out.Items[0].ProjectID != "p1" || out.Items[0].SHA256 == "" {
		t.Fatalf("fallback detail = %+v", out.Items[0])
	}
}

// --- upload: local finding proofs / traffic ---

func TestVulnhubEvidenceUploadFindingProofs(t *testing.T) {
	ctx := context.Background()
	api := newFakeVulnhubEvidenceAPI()
	es := newTestVulnhubEvidenceService(api, newMemVulnhubStore(), testVulnhubConfig())

	// Single screenshot proof (serverTestView has one screenshot).
	out, err := es.Upload(ctx, &vulnhubEvidenceUploadRequest{FindingID: json.RawMessage("7")})
	if err != nil {
		t.Fatalf("Upload(finding): %v", err)
	}
	if out.Source != "finding" || out.FindingID != 7 || out.ProofIndex == nil || *out.ProofIndex != 0 || len(out.Items) != 1 {
		t.Fatalf("outcome = %+v", out)
	}
	if len(api.uploads) != 1 {
		t.Fatalf("uploads = %d", len(api.uploads))
	}
	up := api.uploads[0]
	if up.Filename != "finding-7-step-1.png" || up.Kind != "screenshot" || string(up.Content) != "fake-png" || !strings.Contains(up.Caption, "finding#7") {
		t.Fatalf("proof upload = %+v", up)
	}
	if out.Items[0].ID != "ev1" || out.Items[0].Kind != "screenshot" {
		t.Fatalf("detail = %+v", out.Items[0])
	}

	// String finding ids are accepted; overrides replace proof metadata.
	api2 := newFakeVulnhubEvidenceAPI()
	es2 := newTestVulnhubEvidenceService(api2, newMemVulnhubStore(), testVulnhubConfig())
	out2, err := es2.Upload(ctx, &vulnhubEvidenceUploadRequest{
		FindingID: json.RawMessage(`"7"`), Filename: "custom.jpg", MIME: "image/jpeg", Kind: "file", Caption: "自定义说明",
	})
	if err != nil {
		t.Fatalf("Upload(finding overrides): %v", err)
	}
	if got := api2.uploads[0]; got.Filename != "custom.jpg" || got.MIME != "image/jpeg" || got.Kind != "file" || got.Caption != "自定义说明" {
		t.Fatalf("override upload = %+v", got)
	}
	if out2.ProofIndex == nil || *out2.ProofIndex != 0 {
		t.Fatalf("override proof index = %+v", out2.ProofIndex)
	}

	// Multi-proof finding: no index => upload all; overrides require an index.
	multi := serverTestView()
	multi.Screenshots = []vulnhub.Screenshot{
		{Filename: "finding-7-step-1.png", MIME: "image/png", Content: []byte("shot-1")},
		{Filename: "finding-7-step-2.png", MIME: "image/png", Content: []byte("shot-2")},
	}
	api3 := newFakeVulnhubEvidenceAPI()
	es3 := newTestVulnhubEvidenceService(api3, newMemVulnhubStore(), testVulnhubConfig())
	es3.build = func(context.Context, int64) (*vulnhub.FindingView, error) { return multi, nil }
	out3, err := es3.Upload(ctx, &vulnhubEvidenceUploadRequest{FindingID: json.RawMessage("7")})
	if err != nil {
		t.Fatalf("Upload(multi): %v", err)
	}
	if len(out3.Items) != 2 || out3.ProofIndex != nil || len(api3.uploads) != 2 || string(api3.uploads[1].Content) != "shot-2" {
		t.Fatalf("multi outcome=%+v uploads=%d", out3, len(api3.uploads))
	}
	_, err = es3.Upload(ctx, &vulnhubEvidenceUploadRequest{FindingID: json.RawMessage("7"), Caption: "override without index"})
	if ee := asVulnhubEvidenceError(t, err); ee.Code != "EVIDENCE_PROOF_SELECTION_REQUIRED" {
		t.Fatalf("override without index = %+v", ee)
	}
	if len(api3.uploads) != 2 {
		t.Fatalf("rejected override still uploaded: %d", len(api3.uploads))
	}
	idx := 1
	out4, err := es3.Upload(ctx, &vulnhubEvidenceUploadRequest{FindingID: json.RawMessage("7"), ProofIndex: &idx})
	if err != nil {
		t.Fatalf("Upload(proofIndex=1): %v", err)
	}
	if len(api3.uploads) != 3 || api3.uploads[2].Filename != "finding-7-step-2.png" || out4.ProofIndex == nil || *out4.ProofIndex != 1 {
		t.Fatalf("selected proof = %+v / uploads=%d", out4.ProofIndex, len(api3.uploads))
	}
	bad := 2
	if _, err := es3.Upload(ctx, &vulnhubEvidenceUploadRequest{FindingID: json.RawMessage("7"), ProofIndex: &bad}); asVulnhubEvidenceError(t, err).Code != "EVIDENCE_PROOF_INDEX_INVALID" {
		t.Fatalf("out-of-range proofIndex: %v", err)
	}
	if _, err := es3.Upload(ctx, &vulnhubEvidenceUploadRequest{FindingID: json.RawMessage("7"), EvidenceRef: "proof:1", ProofIndex: &idx}); err != nil {
		t.Fatalf("matching proof ref/index: %v", err)
	}
	if _, err := es3.Upload(ctx, &vulnhubEvidenceUploadRequest{FindingID: json.RawMessage("7"), EvidenceRef: "proof:0", ProofIndex: &idx}); asVulnhubEvidenceError(t, err).Code != "EVIDENCE_REF_INVALID" {
		t.Fatalf("conflicting proof ref/index: %v", err)
	}

	// evidenceRef=finding:<id> is an alias for findingId.
	api4 := newFakeVulnhubEvidenceAPI()
	es4 := newTestVulnhubEvidenceService(api4, newMemVulnhubStore(), testVulnhubConfig())
	out5, err := es4.Upload(ctx, &vulnhubEvidenceUploadRequest{EvidenceRef: "finding:7"})
	if err != nil || out5.FindingID != 7 || len(api4.uploads) != 1 {
		t.Fatalf("finding ref = %+v err=%v uploads=%d", out5, err, len(api4.uploads))
	}
	if _, err := es4.Upload(ctx, &vulnhubEvidenceUploadRequest{FindingID: json.RawMessage("7"), EvidenceRef: "finding:9"}); asVulnhubEvidenceError(t, err).Code != "EVIDENCE_REF_INVALID" {
		t.Fatalf("mismatched finding ref: %v", err)
	}

	// Finding without local proof material => 422, zero uploads.
	api5 := newFakeVulnhubEvidenceAPI()
	es5 := newTestVulnhubEvidenceService(api5, newMemVulnhubStore(), testVulnhubConfig())
	es5.build = func(context.Context, int64) (*vulnhub.FindingView, error) {
		return &vulnhub.FindingView{ID: 7, Title: "empty"}, nil
	}
	if _, err := es5.Upload(ctx, &vulnhubEvidenceUploadRequest{FindingID: json.RawMessage("7")}); asVulnhubEvidenceError(t, err).Code != "EVIDENCE_SOURCE_EMPTY" {
		t.Fatalf("empty finding: %v", err)
	}
	if len(api5.uploads) != 0 {
		t.Fatalf("empty finding uploaded %d", len(api5.uploads))
	}

	// Missing finding => 404 FINDING_NOT_FOUND.
	es6 := newTestVulnhubEvidenceService(newFakeVulnhubEvidenceAPI(), newMemVulnhubStore(), testVulnhubConfig())
	es6.build = func(context.Context, int64) (*vulnhub.FindingView, error) { return nil, errVulnhubFindingNotFound }
	if _, err := es6.Upload(ctx, &vulnhubEvidenceUploadRequest{FindingID: json.RawMessage("404")}); asVulnhubEvidenceError(t, err).Code != "FINDING_NOT_FOUND" {
		t.Fatalf("missing finding: %v", err)
	}
}

func TestVulnhubEvidenceUploadFindingMultiProof401Halts(t *testing.T) {
	ctx := context.Background()
	multi := serverTestView()
	multi.Screenshots = []vulnhub.Screenshot{
		{Filename: "s1.png", MIME: "image/png", Content: []byte("one")},
		{Filename: "s2.png", MIME: "image/png", Content: []byte("two")},
	}
	api := newFakeVulnhubEvidenceAPI()
	api.uploadErr = &vulnhub.APIError{Status: http.StatusUnauthorized, Code: "ARTEX_KEY_REVOKED", Message: "revoked"}
	api.failUploadAt = 2
	store := newMemVulnhubStore()
	es := newTestVulnhubEvidenceService(api, store, testVulnhubConfig())
	es.build = func(context.Context, int64) (*vulnhub.FindingView, error) { return multi, nil }

	_, err := es.Upload(ctx, &vulnhubEvidenceUploadRequest{FindingID: json.RawMessage("7")})
	ee := asVulnhubEvidenceError(t, err)
	if ee.Status != http.StatusBadGateway || ee.Code != "ARTEX_KEY_REVOKED" || !ee.Halted {
		t.Fatalf("401 error = %+v", ee)
	}
	if len(api.uploads) != 1 || store.halt == nil {
		t.Fatalf("uploads=%d halt=%+v", len(api.uploads), store.halt)
	}
	// The second upload fails before a detail read: upload, read-back, upload.
	if got := api.calls; len(got) != 3 || got[0] != "UploadEvidence:p1" || got[1] != "GetEvidence:ev1" || got[2] != "UploadEvidence:p1" {
		t.Fatalf("calls = %v", got)
	}

	// Halted: the next write is rejected locally with zero remote calls.
	before := len(api.calls)
	_, err = es.Upload(ctx, &vulnhubEvidenceUploadRequest{FindingID: json.RawMessage("7")})
	if ee := asVulnhubEvidenceError(t, err); ee.Status != http.StatusConflict || ee.Code != "VULNHUB_HALTED" || !ee.Halted {
		t.Fatalf("halted error = %+v", ee)
	}
	if len(api.calls) != before {
		t.Fatalf("halted upload reached the platform: %v", api.calls[before:])
	}

	// Rotating the key clears the stale halt and lets the write through.
	cfg := testVulnhubConfig()
	cfg.APIKey = "vh_artex_rotated_key"
	es2 := newTestVulnhubEvidenceService(api, store, cfg)
	es2.build = func(context.Context, int64) (*vulnhub.FindingView, error) { return serverTestView(), nil }
	api.uploadErr = nil
	if _, err := es2.Upload(ctx, &vulnhubEvidenceUploadRequest{FindingID: json.RawMessage("7")}); err != nil {
		t.Fatalf("rotated key upload: %v", err)
	}
	if store.halt != nil {
		t.Fatalf("rotated key did not clear stale halt: %+v", store.halt)
	}
}

func TestVulnhubEvidenceUploadLocalTraffic(t *testing.T) {
	ctx := context.Background()
	api := newFakeVulnhubEvidenceAPI()
	local := &fakeVulnhubEvidenceLocal{bodies: map[string][]byte{
		"7:3:request":  []byte("GET /search?q=1 HTTP/1.1\r\nHost: target.example\r\n\r\n"),
		"7:3:response": []byte("HTTP/1.1 200 OK\r\n\r\n<html>reflected</html>"),
	}}
	es := newTestVulnhubEvidenceService(api, newMemVulnhubStore(), testVulnhubConfig())
	es.local = local

	out, err := es.Upload(ctx, &vulnhubEvidenceUploadRequest{FindingID: json.RawMessage("7"), EvidenceRef: "traffic:3:request"})
	if err != nil {
		t.Fatalf("Upload(traffic): %v", err)
	}
	if out.Source != "traffic" || out.FindingID != 7 || len(out.Items) != 1 || out.ProofIndex != nil {
		t.Fatalf("outcome = %+v", out)
	}
	if len(local.calls) != 1 || local.calls[0] != "7:3:request" {
		t.Fatalf("local calls = %v", local.calls)
	}
	up := api.uploads[0]
	if up.Kind != "http" || up.Filename != "traffic-finding-7-binding-3-request.http" || !strings.Contains(up.Caption, "binding#3") ||
		!strings.Contains(string(up.Content), "GET /search") {
		t.Fatalf("traffic upload = %+v", up)
	}

	// Self-contained ref carries the finding id; overrides apply.
	out2, err := es.Upload(ctx, &vulnhubEvidenceUploadRequest{EvidenceRef: "traffic:7:3:response", Filename: "resp.txt", Kind: "file", Caption: "原始响应"})
	if err != nil {
		t.Fatalf("Upload(self-contained traffic): %v", err)
	}
	up2 := api.uploads[1]
	if out2.FindingID != 7 || up2.Filename != "resp.txt" || up2.Kind != "file" || up2.Caption != "原始响应" || !strings.Contains(string(up2.Content), "200 OK") {
		t.Fatalf("self-contained traffic = %+v outcome=%+v", up2, out2)
	}

	// Invalid refs / mismatches: zero additional uploads or local reads.
	uploadsBefore, localBefore := len(api.uploads), len(local.calls)
	for _, tc := range []struct {
		name string
		req  vulnhubEvidenceUploadRequest
		code string
	}{
		{"finding mismatch", vulnhubEvidenceUploadRequest{FindingID: json.RawMessage("7"), EvidenceRef: "traffic:8:3:request"}, "EVIDENCE_REF_INVALID"},
		{"bad side", vulnhubEvidenceUploadRequest{FindingID: json.RawMessage("7"), EvidenceRef: "traffic:3:body"}, "EVIDENCE_REF_INVALID"},
		{"bad binding", vulnhubEvidenceUploadRequest{FindingID: json.RawMessage("7"), EvidenceRef: "traffic:0:request"}, "EVIDENCE_REF_INVALID"},
		{"proofIndex with traffic", vulnhubEvidenceUploadRequest{FindingID: json.RawMessage("7"), EvidenceRef: "traffic:3:request", ProofIndex: new(int)}, "EVIDENCE_REF_INVALID"},
		{"traffic without finding", vulnhubEvidenceUploadRequest{EvidenceRef: "traffic:3:request"}, "EVIDENCE_REF_INVALID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := es.Upload(ctx, &tc.req)
			if ee := asVulnhubEvidenceError(t, err); ee.Code != tc.code {
				t.Fatalf("code = %q, want %q (%v)", ee.Code, tc.code, err)
			}
		})
	}
	if len(api.uploads) != uploadsBefore || len(local.calls) != localBefore {
		t.Fatalf("invalid traffic refs had side effects: uploads=%d local=%d", len(api.uploads), len(local.calls))
	}

	// Not found / empty / too large / reader failure.
	if _, err := es.Upload(ctx, &vulnhubEvidenceUploadRequest{FindingID: json.RawMessage("7"), EvidenceRef: "traffic:9:request"}); asVulnhubEvidenceError(t, err).Code != "LOCAL_EVIDENCE_NOT_FOUND" {
		t.Fatalf("missing local traffic: %v", err)
	}
	local.bodies["7:4:request"] = []byte{}
	if _, err := es.Upload(ctx, &vulnhubEvidenceUploadRequest{FindingID: json.RawMessage("7"), EvidenceRef: "traffic:4:request"}); asVulnhubEvidenceError(t, err).Code != "EVIDENCE_SOURCE_EMPTY" {
		t.Fatalf("empty local traffic: %v", err)
	}
	local.err = errVulnhubEvidenceLocalTooLarge
	if ee := asVulnhubEvidenceError(t, func() error {
		_, e := es.Upload(ctx, &vulnhubEvidenceUploadRequest{FindingID: json.RawMessage("7"), EvidenceRef: "traffic:3:request"})
		return e
	}()); ee.Status != http.StatusRequestEntityTooLarge || ee.Code != "EVIDENCE_TOO_LARGE" {
		t.Fatalf("oversize local traffic = %+v", ee)
	}
	local.err = errors.New("disk gone")
	if ee := asVulnhubEvidenceError(t, func() error {
		_, e := es.Upload(ctx, &vulnhubEvidenceUploadRequest{FindingID: json.RawMessage("7"), EvidenceRef: "traffic:3:request"})
		return e
	}()); ee.Status != http.StatusInternalServerError || ee.Code != "LOCAL_EVIDENCE_READ_FAILED" {
		t.Fatalf("local read failure = %+v", ee)
	}
}

func TestVulnhubEvidenceUploadHalted(t *testing.T) {
	ctx := context.Background()
	api := newFakeVulnhubEvidenceAPI()
	es := newTestVulnhubEvidenceService(api, newMemVulnhubStore(), testVulnhubConfig())
	es.store = haltedEvidenceStore(es)
	_, err := es.Upload(ctx, &vulnhubEvidenceUploadRequest{Base64: "aGVsbG8=", Filename: "a.txt", MIME: "text/plain"})
	ee := asVulnhubEvidenceError(t, err)
	if ee.Status != http.StatusConflict || ee.Code != "VULNHUB_HALTED" || !ee.Halted {
		t.Fatalf("halted upload = %+v", ee)
	}
	if len(api.calls) != 0 {
		t.Fatalf("halted upload called the platform: %v", api.calls)
	}
}

// --- signed URLs ---

func TestVulnhubEvidenceSignedURLsAllowlistAndRewriting(t *testing.T) {
	ctx := context.Background()
	api := newFakeVulnhubEvidenceAPI()
	api.seedEvidence("e1", "p1")
	api.seedEvidence("e2", "p2")
	api.signedRes = &vulnhub.SignedEvidenceURLResult{Items: []vulnhub.SignedEvidenceURL{
		{Path: "/uploads/o1/p1/ab/x.png", URL: "/uploads/o1/p1/ab/x.png?sig=abc&exp=1790000000", ExpiresAt: "2026-12-23T12:05:00.000Z", EvidenceID: "e1"},
		{Path: "/uploads/o1/p1/cd/y.png", URL: "/uploads/o1/p1/cd/y.png?sig=def&exp=1790000000", ExpiresAt: "2026-12-23T12:05:00.000Z"},
	}}
	es := newTestVulnhubEvidenceService(api, newMemVulnhubStore(), testVulnhubConfig())

	out, err := es.SignedURLs(ctx, &vulnhubEvidenceSignedURLRequest{
		Paths:       []string{"/uploads/o1/p1/ab/x.png", "o1/p1/ab/x.png"},
		EvidenceIDs: []string{"e1", "missing", "e1"},
	})
	if err != nil {
		t.Fatalf("SignedURLs: %v", err)
	}
	if len(out.Items) != 2 {
		t.Fatalf("items = %+v", out.Items)
	}
	if out.Items[0].URL != "https://vh.example/uploads/o1/p1/ab/x.png?sig=abc&exp=1790000000" ||
		out.Items[0].RelativeURL != "/uploads/o1/p1/ab/x.png?sig=abc&exp=1790000000" {
		t.Fatalf("rewritten item = %+v", out.Items[0])
	}
	if out.Items[0].EvidenceID != "e1" || out.Items[0].ExpiresAt == "" {
		t.Fatalf("item metadata = %+v", out.Items[0])
	}
	if len(out.ProjectIDs) != 1 || out.ProjectIDs[0] != "p1" {
		t.Fatalf("project ids = %v", out.ProjectIDs)
	}
	// One detail lookup for the deduplicated id; the unknown id is ignored.
	if n := api.callsWithPrefix("GetEvidence:"); n != 2 {
		t.Fatalf("GetEvidence calls = %d, want 2 (e1, missing): %v", n, api.calls)
	}
	if len(api.signedReq.Paths) != 2 || len(api.signedReq.EvidenceIDs) != 3 {
		t.Fatalf("signed request = %+v", api.signedReq)
	}

	// A path carrying a non-allowlisted project rejects the whole batch before
	// any remote call.
	before := len(api.calls)
	_, err = es.SignedURLs(ctx, &vulnhubEvidenceSignedURLRequest{Paths: []string{"/uploads/o1/p2/ab/x.png"}})
	if ee := asVulnhubEvidenceError(t, err); ee.Status != http.StatusForbidden || ee.Code != "ARTEX_PROJECT_DENIED" {
		t.Fatalf("denied path = %+v", ee)
	}
	if len(api.calls) != before {
		t.Fatalf("denied path reached the platform: %v", api.calls[before:])
	}

	// A known evidence id from a foreign project rejects the batch.
	before = len(api.calls)
	signedBefore := api.callsWithPrefix("SignedEvidenceURLs")
	_, err = es.SignedURLs(ctx, &vulnhubEvidenceSignedURLRequest{EvidenceIDs: []string{"e1", "e2"}})
	if ee := asVulnhubEvidenceError(t, err); ee.Status != http.StatusForbidden || ee.Code != "ARTEX_PROJECT_DENIED" {
		t.Fatalf("foreign id = %+v", ee)
	}
	if api.callsWithPrefix("SignedEvidenceURLs") != signedBefore {
		t.Fatalf("foreign id still signed: %v", api.calls)
	}
	if len(api.calls) != before+2 {
		t.Fatalf("unexpected foreign id lookup calls: %v", api.calls[before:])
	}

	// logos/... are organization logos, not project evidence: no project check.
	api.signedReq = vulnhub.SignedEvidenceURLInput{}
	api.signedRes = &vulnhub.SignedEvidenceURLResult{Items: []vulnhub.SignedEvidenceURL{}}
	if _, err := es.SignedURLs(ctx, &vulnhubEvidenceSignedURLRequest{Paths: []string{"logos/o1/logo.png"}}); err != nil {
		t.Fatalf("logo signed-url: %v", err)
	}
	if len(api.signedReq.Paths) != 1 || api.signedReq.Paths[0] != "logos/o1/logo.png" {
		t.Fatalf("logo signed request = %+v", api.signedReq)
	}
}

func TestVulnhubEvidenceSignedURLsValidation(t *testing.T) {
	ctx := context.Background()
	api := newFakeVulnhubEvidenceAPI()
	es := newTestVulnhubEvidenceService(api, newMemVulnhubStore(), testVulnhubConfig())
	tooMany := make([]string, vulnhub.MaxSignedEvidenceURLs+1)
	for i := range tooMany {
		tooMany[i] = "e1"
	}
	cases := []struct {
		name string
		req  vulnhubEvidenceSignedURLRequest
		code string
	}{
		{"empty", vulnhubEvidenceSignedURLRequest{}, "EVIDENCE_SIGNED_URL_INPUT_REQUIRED"},
		{"too many", vulnhubEvidenceSignedURLRequest{EvidenceIDs: tooMany}, "EVIDENCE_SIGNED_URL_TOO_MANY"},
		{"empty path", vulnhubEvidenceSignedURLRequest{Paths: []string{" "}}, "EVIDENCE_PATH_INVALID"},
		{"traversal", vulnhubEvidenceSignedURLRequest{Paths: []string{"/uploads/o1/p1/../p2/x.png"}}, "EVIDENCE_PATH_INVALID"},
		{"encoded traversal", vulnhubEvidenceSignedURLRequest{Paths: []string{"/uploads/o1/p1/%2e%2e/p2/x.png"}}, "EVIDENCE_PATH_INVALID"},
		{"absolute url", vulnhubEvidenceSignedURLRequest{Paths: []string{"https://evil.example/uploads/o1/p1/x.png"}}, "EVIDENCE_PATH_INVALID"},
		{"no project", vulnhubEvidenceSignedURLRequest{Paths: []string{"foo/bar.png"}}, "EVIDENCE_PATH_INVALID"},
		{"hidden segment", vulnhubEvidenceSignedURLRequest{Paths: []string{"/uploads/o1/p1/.secret/x.png"}}, "EVIDENCE_PATH_INVALID"},
		{"empty evidence id", vulnhubEvidenceSignedURLRequest{EvidenceIDs: []string{" "}}, "EVIDENCE_ID_INVALID"},
		{"overlong path", vulnhubEvidenceSignedURLRequest{Paths: []string{"/uploads/o1/p1/" + strings.Repeat("a", 520) + ".png"}}, "EVIDENCE_PATH_INVALID"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := es.SignedURLs(ctx, &tc.req)
			if ee := asVulnhubEvidenceError(t, err); ee.Status != http.StatusBadRequest || ee.Code != tc.code {
				t.Fatalf("error = %+v, want 400/%s", ee, tc.code)
			}
		})
	}
	if len(api.calls) != 0 {
		t.Fatalf("invalid signed-url requests made remote calls: %v", api.calls)
	}
}

func TestVulnhubEvidenceSignedURLsPlatformError(t *testing.T) {
	ctx := context.Background()
	api := newFakeVulnhubEvidenceAPI()
	api.seedEvidence("e1", "p1")
	api.signedErr = &vulnhub.APIError{Status: http.StatusBadRequest, Code: "INVALID_UPLOAD_PATH", Message: "非法上传路径"}
	es := newTestVulnhubEvidenceService(api, newMemVulnhubStore(), testVulnhubConfig())
	_, err := es.SignedURLs(ctx, &vulnhubEvidenceSignedURLRequest{EvidenceIDs: []string{"e1"}})
	ee := asVulnhubEvidenceError(t, err)
	if ee.Status != http.StatusBadRequest || ee.Code != "INVALID_UPLOAD_PATH" || ee.UpstreamStatus != http.StatusBadRequest {
		t.Fatalf("platform signed-url error = %+v", ee)
	}
}

func TestVulnhubPlatformUploadBase(t *testing.T) {
	cases := map[string]string{
		"https://vh.example/api/v1":         "https://vh.example",
		"https://vh.example/api/v1/":        "https://vh.example",
		"https://vh.example":                "https://vh.example",
		"http://127.0.0.1:8080/base/api/v1": "http://127.0.0.1:8080/base",
		"              ":                    "",
		"not a url":                         "",
	}
	for in, want := range cases {
		if got := vulnhubPlatformUploadBase(in); got != want {
			t.Errorf("vulnhubPlatformUploadBase(%q) = %q, want %q", in, got, want)
		}
	}
}

// --- attach ---

func TestVulnhubEvidenceAttachVulnAndChain(t *testing.T) {
	ctx := context.Background()
	api := newFakeVulnhubEvidenceAPI()
	api.seedEvidence("e1", "p1")
	api.seedTarget("vuln", "v1", "p1")
	api.seedTarget("chain", "c1", "p1")
	api.attachRes = json.RawMessage(`{"id":"e1","projectId":"p1","vulnId":"v1","sortOrder":3,"linked":true}`)
	es := newTestVulnhubEvidenceService(api, newMemVulnhubStore(), testVulnhubConfig())
	sortOrder := 3

	out, err := es.Attach(ctx, &vulnhubEvidenceAttachRequest{TargetType: "vuln", TargetID: "v1", EvidenceID: "e1", SortOrder: &sortOrder})
	if err != nil {
		t.Fatalf("Attach(vuln): %v", err)
	}
	if out.TargetType != "vuln" || out.TargetID != "v1" || out.EvidenceID != "e1" || out.ProjectID != "p1" || string(out.Response) != string(api.attachRes) {
		t.Fatalf("outcome = %+v", out)
	}
	if api.attachType != "vuln" || api.attachTarget != "v1" || api.attachIn.EvidenceID != "e1" || api.attachIn.SortOrder == nil || *api.attachIn.SortOrder != 3 {
		t.Fatalf("platform attach input = type %q target %q in %+v", api.attachType, api.attachTarget, api.attachIn)
	}
	wantCalls := []string{"GetEvidence:e1", "GetEvidenceTarget:vuln:v1", "AttachEvidence:vuln:v1"}
	if len(api.calls) != len(wantCalls) {
		t.Fatalf("calls = %v, want %v", api.calls, wantCalls)
	}
	for i := range wantCalls {
		if api.calls[i] != wantCalls[i] {
			t.Errorf("call[%d] = %q, want %q", i, api.calls[i], wantCalls[i])
		}
	}

	// Chain: platform returns the chain detail; sortOrder is never sent.
	api.attachRes = json.RawMessage(`{"id":"c1","projectId":"p1","evidences":[{"evidenceId":"e1"}]}`)
	out2, err := es.Attach(ctx, &vulnhubEvidenceAttachRequest{TargetType: "chain", TargetID: "c1", EvidenceID: "e1", SortOrder: &sortOrder})
	if err != nil {
		t.Fatalf("Attach(chain): %v", err)
	}
	if out2.TargetType != "chain" || string(out2.Response) != string(api.attachRes) {
		t.Fatalf("chain outcome = %+v", out2)
	}
	if api.attachType != "chain" || api.attachTarget != "c1" || api.attachIn.SortOrder != nil {
		t.Fatalf("chain attach input = type %q target %q in %+v", api.attachType, api.attachTarget, api.attachIn)
	}
}

func TestVulnhubEvidenceAttachGuardsAndErrors(t *testing.T) {
	ctx := context.Background()
	api := newFakeVulnhubEvidenceAPI()
	api.seedEvidence("e1", "p1")
	api.seedTarget("vuln", "v1", "p1")
	api.seedTarget("chain", "c3", "p3")
	api.attachRes = json.RawMessage(`{"id":"e1","linked":true}`)
	cfg := testVulnhubConfig()
	cfg.ProjectIDs = []string{"p1", "p3"}
	es := newTestVulnhubEvidenceService(api, newMemVulnhubStore(), cfg)

	if _, err := es.Attach(ctx, &vulnhubEvidenceAttachRequest{TargetType: "file", TargetID: "v1", EvidenceID: "e1"}); asVulnhubEvidenceError(t, err).Code != "TARGET_TYPE_INVALID" {
		t.Fatalf("bad targetType: %v", err)
	}
	if _, err := es.Attach(ctx, &vulnhubEvidenceAttachRequest{TargetType: "vuln", TargetID: "v1", EvidenceID: "e1", SortOrder: new(int)}); err != nil {
		t.Fatalf("sortOrder=0 should be accepted: %v", err)
	}

	// Evidence and target in different (both allowed) projects => 400, zero attach.
	api.calls = nil
	_, err := es.Attach(ctx, &vulnhubEvidenceAttachRequest{TargetType: "chain", TargetID: "c3", EvidenceID: "e1"})
	if ee := asVulnhubEvidenceError(t, err); ee.Status != http.StatusBadRequest || ee.Code != "EVIDENCE_PROJECT_MISMATCH" {
		t.Fatalf("mismatch error = %+v", ee)
	}
	if n := api.callsWithPrefix("AttachEvidence"); n != 0 {
		t.Fatalf("mismatch still attached: %v", api.calls)
	}

	// Evidence owned by a non-allowlisted project.
	api.seedEvidence("e2", "p2")
	api.calls = nil
	if _, err := es.Attach(ctx, &vulnhubEvidenceAttachRequest{TargetType: "vuln", TargetID: "v1", EvidenceID: "e2"}); asVulnhubEvidenceError(t, err).Code != "ARTEX_PROJECT_DENIED" {
		t.Fatalf("foreign evidence attach: %v", err)
	}
	if len(api.calls) != 1 {
		t.Fatalf("foreign evidence should stop after evidence lookup: %v", api.calls)
	}

	// Target owned by a non-allowlisted project.
	api.seedEvidence("e3", "p1")
	api.seedTarget("chain", "c2", "p2")
	api.calls = nil
	if _, err := es.Attach(ctx, &vulnhubEvidenceAttachRequest{TargetType: "chain", TargetID: "c2", EvidenceID: "e3"}); asVulnhubEvidenceError(t, err).Code != "ARTEX_PROJECT_DENIED" {
		t.Fatalf("foreign target attach: %v", err)
	}
	if n := api.callsWithPrefix("AttachEvidence"); n != 0 {
		t.Fatalf("foreign target still attached: %v", api.calls)
	}

	// Unknown evidence / unknown target.
	if _, err := es.Attach(ctx, &vulnhubEvidenceAttachRequest{TargetType: "vuln", TargetID: "v1", EvidenceID: "e404"}); asVulnhubEvidenceError(t, err).Code != "EVIDENCE_NOT_FOUND" {
		t.Fatalf("missing evidence attach: %v", err)
	}
	if _, err := es.Attach(ctx, &vulnhubEvidenceAttachRequest{TargetType: "vuln", TargetID: "v404", EvidenceID: "e1"}); asVulnhubEvidenceError(t, err).Code != "VULN_NOT_FOUND" {
		t.Fatalf("missing vuln attach: %v", err)
	}
	if _, err := es.Attach(ctx, &vulnhubEvidenceAttachRequest{TargetType: "chain", TargetID: "c404", EvidenceID: "e1"}); asVulnhubEvidenceError(t, err).Code != "CHAIN_NOT_FOUND" {
		t.Fatalf("missing chain attach: %v", err)
	}

	// Negative sortOrder.
	neg := -1
	if _, err := es.Attach(ctx, &vulnhubEvidenceAttachRequest{TargetType: "vuln", TargetID: "v1", EvidenceID: "e1", SortOrder: &neg}); asVulnhubEvidenceError(t, err).Code != "SORT_ORDER_INVALID" {
		t.Fatalf("negative sortOrder: %v", err)
	}

	// Halted => 409, zero calls.
	halted := newTestVulnhubEvidenceService(api, newMemVulnhubStore(), cfg)
	halted.store = haltedEvidenceStore(halted)
	api.calls = nil
	if _, err := halted.Attach(ctx, &vulnhubEvidenceAttachRequest{TargetType: "vuln", TargetID: "v1", EvidenceID: "e1"}); asVulnhubEvidenceError(t, err).Code != "VULNHUB_HALTED" {
		t.Fatalf("halted attach: %v", err)
	}
	if len(api.calls) != 0 {
		t.Fatalf("halted attach reached the platform: %v", api.calls)
	}

	// Attach 401 => halt persisted, 502 halted.
	api.attachErr = &vulnhub.APIError{Status: http.StatusUnauthorized, Code: "ARTEX_KEY_REVOKED", Message: "revoked"}
	store := newMemVulnhubStore()
	es4 := newTestVulnhubEvidenceService(api, store, testVulnhubConfig())
	_, err = es4.Attach(ctx, &vulnhubEvidenceAttachRequest{TargetType: "vuln", TargetID: "v1", EvidenceID: "e1"})
	if ee := asVulnhubEvidenceError(t, err); ee.Status != http.StatusBadGateway || !ee.Halted || store.halt == nil {
		t.Fatalf("attach 401 = %+v halt=%+v", ee, store.halt)
	}
}

// --- update ---

func TestVulnhubEvidenceUpdate(t *testing.T) {
	ctx := context.Background()
	api := newFakeVulnhubEvidenceAPI()
	api.seedEvidence("e1", "p1")
	api.seedEvidence("e2", "p2")
	es := newTestVulnhubEvidenceService(api, newMemVulnhubStore(), testVulnhubConfig())
	caption := "新的说明"
	ev, err := es.Update(ctx, "e1", &vulnhubEvidenceUpdateRequest{Caption: &caption})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if ev.Caption == nil || *ev.Caption != caption || api.updateID != "e1" || api.updateIn.Caption == nil || *api.updateIn.Caption != caption {
		t.Fatalf("updated = %+v api in = %+v", ev, api.updateIn)
	}
	// Empty caption clears the caption (explicit pointer to "").
	empty := ""
	if ev, err = es.Update(ctx, "e1", &vulnhubEvidenceUpdateRequest{Caption: &empty}); err != nil || ev.Caption == nil || *ev.Caption != "" {
		t.Fatalf("clear caption = %+v err=%v", ev, err)
	}

	api.calls = nil
	if _, err := es.Update(ctx, "e2", &vulnhubEvidenceUpdateRequest{Caption: &caption}); asVulnhubEvidenceError(t, err).Code != "ARTEX_PROJECT_DENIED" {
		t.Fatalf("foreign update: %v", err)
	}
	if n := api.callsWithPrefix("UpdateEvidence"); n != 0 || len(api.calls) != 1 {
		t.Fatalf("foreign update reached the platform: %v", api.calls)
	}
	if _, err := es.Update(ctx, "e1", &vulnhubEvidenceUpdateRequest{Caption: new(string)}); err != nil {
		t.Fatalf("no-op update: %v", err)
	}

	long := strings.Repeat("长", 501)
	api.calls = nil
	if _, err := es.Update(ctx, "e1", &vulnhubEvidenceUpdateRequest{Caption: &long}); asVulnhubEvidenceError(t, err).Code != "EVIDENCE_CAPTION_INVALID" {
		t.Fatalf("long caption: %v", err)
	}
	if len(api.calls) != 0 {
		t.Fatalf("invalid caption reached the platform: %v", api.calls)
	}

	halted := newTestVulnhubEvidenceService(api, newMemVulnhubStore(), testVulnhubConfig())
	halted.store = haltedEvidenceStore(halted)
	api.calls = nil
	if _, err := halted.Update(ctx, "e1", &vulnhubEvidenceUpdateRequest{Caption: &caption}); asVulnhubEvidenceError(t, err).Code != "VULNHUB_HALTED" {
		t.Fatalf("halted update: %v", err)
	}
	if len(api.calls) != 0 {
		t.Fatalf("halted update reached the platform: %v", api.calls)
	}
}

// --- error mapping / halt ---

func TestVulnhubEvidenceUpstreamErrorMapping(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name       string
		apiErr     error
		wantStatus int
		wantCode   string
		wantHalt   bool
	}{
		{"400 code", &vulnhub.APIError{Status: 400, Code: "EVIDENCE_BAD_FILE", Message: "bad file"}, 400, "EVIDENCE_BAD_FILE", false},
		{"400 bare", &vulnhub.APIError{Status: 400, Message: "bad"}, 400, "VULNHUB_BAD_REQUEST", false},
		{"403 project denied", &vulnhub.APIError{Status: 403, Code: "ARTEX_PROJECT_DENIED", Message: "denied"}, 403, "ARTEX_PROJECT_DENIED", false},
		{"404 coded", &vulnhub.APIError{Status: 404, Code: "EVIDENCE_NOT_FOUND", Message: "gone"}, 404, "EVIDENCE_NOT_FOUND", false},
		{"404 bare", &vulnhub.APIError{Status: 404, Message: "gone"}, 404, "EVIDENCE_NOT_FOUND", false},
		{"409", &vulnhub.APIError{Status: 409, Code: "TICKET_CALLBACK_REQUIRED", Message: "callback"}, 409, "TICKET_CALLBACK_REQUIRED", false},
		{"413", &vulnhub.APIError{Status: 413, Code: "EVIDENCE_TOO_LARGE", Message: "too big"}, 413, "EVIDENCE_TOO_LARGE", false},
		{"429", &vulnhub.APIError{Status: 429, Code: "RATE_LIMITED", Message: "slow"}, 429, "RATE_LIMITED", false},
		{"500", &vulnhub.APIError{Status: 500, Code: "INTERNAL", Message: "boom"}, 502, "INTERNAL", false},
		{"401 revoked", &vulnhub.APIError{Status: 401, Code: "ARTEX_KEY_REVOKED", Message: "revoked"}, 502, "ARTEX_KEY_REVOKED", true},
		{"401 bare", &vulnhub.APIError{Status: 401, Message: "no auth"}, 502, "ARTEX_KEY_REVOKED", true},
		{"transport", errors.New("connection refused"), 502, "VULNHUB_UPSTREAM_ERROR", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := newFakeVulnhubEvidenceAPI()
			api.getErr = tc.apiErr
			store := newMemVulnhubStore()
			es := newTestVulnhubEvidenceService(api, store, testVulnhubConfig())
			_, err := es.Get(ctx, "e1")
			ee := asVulnhubEvidenceError(t, err)
			if ee.Status != tc.wantStatus || ee.Code != tc.wantCode || ee.Halted != tc.wantHalt {
				t.Fatalf("error = %+v, want %d/%s/halt=%v", ee, tc.wantStatus, tc.wantCode, tc.wantHalt)
			}
			if tc.wantHalt {
				if store.halt == nil || store.halt.Code != tc.wantCode {
					t.Fatalf("halt = %+v", store.halt)
				}
			} else if store.halt != nil {
				t.Fatalf("unexpected halt: %+v", store.halt)
			}
		})
	}
}

func TestVulnhubEvidence401HaltsAndBlocksWrites(t *testing.T) {
	ctx := context.Background()
	api := newFakeVulnhubEvidenceAPI()
	api.uploadErr = &vulnhub.APIError{Status: http.StatusUnauthorized, Code: "ARTEX_KEY_REVOKED", Message: "revoked"}
	store := newMemVulnhubStore()
	es := newTestVulnhubEvidenceService(api, store, testVulnhubConfig())
	req := &vulnhubEvidenceUploadRequest{Base64: "aGVsbG8=", Filename: "hello.txt", MIME: "text/plain", Kind: "http"}
	_, err := es.Upload(ctx, req)
	ee := asVulnhubEvidenceError(t, err)
	if ee.Status != http.StatusBadGateway || ee.Code != "ARTEX_KEY_REVOKED" || !ee.Halted {
		t.Fatalf("upload 401 = %+v", ee)
	}
	if store.halt == nil {
		t.Fatal("upload 401 did not persist halt")
	}
	calls := len(api.calls)
	api.uploadErr = nil
	_, err = es.Upload(ctx, req)
	if ee := asVulnhubEvidenceError(t, err); ee.Status != http.StatusConflict || ee.Code != "VULNHUB_HALTED" || !ee.Halted {
		t.Fatalf("halted upload = %+v", ee)
	}
	if len(api.calls) != calls {
		t.Fatalf("halted upload reached the platform: %v", api.calls[calls:])
	}
	// Signed-url is a read: it is not pre-blocked by the halt (the platform's
	// 401 response would re-confirm it). List is a read too.
	api.listResult = &vulnhub.EvidenceList{Items: []vulnhub.EvidenceDetail{}, Total: 0, Page: 1, PageSize: 50}
	if _, _, err := es.List(ctx, vulnhubEvidenceListQuery{}); err != nil {
		t.Fatalf("read after halt should still reach the platform: %v", err)
	}
	if len(api.calls) != calls+1 {
		t.Fatalf("read after halt did not call the platform: %v", api.calls)
	}
}

// --- query / payload helpers ---

func TestVulnhubEvidenceQueryParsing(t *testing.T) {
	q, err := parseVulnhubEvidenceListQuery(mapValues("projectId", " p1 ", "page", "2", "pageSize", "500", "kind", " http ", "q", " login "))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if q.ProjectID != "p1" || q.Page != 2 || q.PageSize != 100 || q.Kind != "http" || q.Q != "login" {
		t.Fatalf("parsed = %+v", q)
	}
	for _, raw := range []map[string][]string{
		{"page": {"abc"}},
		{"page": {"0"}},
		{"page": {"-1"}},
		{"pageSize": {"1.5"}},
		{"kind": {strings.Repeat("k", 65)}},
		{"q": {strings.Repeat("q", 501)}},
	} {
		if _, err := parseVulnhubEvidenceListQuery(raw); err == nil {
			t.Errorf("query %v should be rejected", raw)
		} else if ee := asVulnhubEvidenceError(t, err); ee.Status != http.StatusBadRequest || ee.Code != "BAD_QUERY" {
			t.Errorf("query %v error = %+v", raw, ee)
		}
	}
}

func TestDecodeVulnhubEvidenceBase64Cases(t *testing.T) {
	good := []struct {
		name, raw, want, wantMime string
	}{
		{"plain", "aGVsbG8=", "hello", ""},
		{"missing padding", "aGVsbG8", "hello", ""},
		{"whitespace", " aGVs bG8=\n", "hello", ""},
		{"data uri", "data:image/png;base64,aGVsbG8=", "hello", "image/png"},
		{"data uri no mime", "data:;base64,aGVsbG8=", "hello", ""},
		{"data uri charset", "data:text/plain;charset=utf-8;base64,aGVsbG8=", "hello", "text/plain"},
	}
	for _, tc := range good {
		t.Run(tc.name, func(t *testing.T) {
			got, m, err := decodeVulnhubEvidenceBase64(tc.raw)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if string(got) != tc.want || m != tc.wantMime {
				t.Fatalf("got %q mime %q, want %q %q", got, m, tc.want, tc.wantMime)
			}
		})
	}
	bad := []string{"", "   ", "!!!!", "A", "TQ===", "data:image/png,abc", "data:image/png;base64,", "data:image/png;base64,!!!!"}
	for _, raw := range bad {
		if _, _, err := decodeVulnhubEvidenceBase64(raw); err == nil {
			t.Errorf("decode(%q) should fail", raw)
		} else if ee := asVulnhubEvidenceError(t, err); ee.Status != http.StatusBadRequest || ee.Code != "EVIDENCE_BASE64_INVALID" {
			t.Errorf("decode(%q) error = %+v", raw, ee)
		}
	}
}

func TestDecodeVulnhubEvidenceBodyTooLarge(t *testing.T) {
	rec := httptest.NewRecorder()
	body := `{"filename":"` + strings.Repeat("x", 100) + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/vulnhub/evidences", strings.NewReader(body))
	var dst struct {
		Filename string `json:"filename"`
	}
	err := decodeVulnhubEvidenceBody(rec, req, &dst, 32)
	ee := asVulnhubEvidenceError(t, err)
	if ee.Status != http.StatusRequestEntityTooLarge || ee.Code != "EVIDENCE_TOO_LARGE" {
		t.Fatalf("oversize body error = %+v", ee)
	}
	if !strings.Contains(ee.Details, "maxRequestBytes") {
		t.Fatalf("details = %q", ee.Details)
	}
}

func mapValues(kv ...string) map[string][]string {
	out := map[string][]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		out[kv[i]] = append(out[kv[i]], kv[i+1])
	}
	return out
}

// --- routing & handlers ---

func TestVulnhubEvidenceRoutesRegistered(t *testing.T) {
	s := &Server{}
	mux := http.NewServeMux()
	s.registerVulnhubEvidence(mux)

	cases := []struct{ method, path, want string }{
		{http.MethodGet, "/api/vulnhub/evidences", "GET /api/vulnhub/evidences"},
		{http.MethodPost, "/api/vulnhub/evidences", "POST /api/vulnhub/evidences"},
		{http.MethodGet, "/api/vulnhub/evidences/e1", "GET /api/vulnhub/evidences/{id}"},
		{http.MethodPatch, "/api/vulnhub/evidences/e1", "PATCH /api/vulnhub/evidences/{id}"},
		{http.MethodPost, "/api/vulnhub/evidences/signed-url", "POST /api/vulnhub/evidences/signed-url"},
		{http.MethodPost, "/api/vulnhub/evidences/attach", "POST /api/vulnhub/evidences/attach"},
		{http.MethodGet, "/api/vulnhub/vulns/v1/evidences", "GET /api/vulnhub/vulns/{vulnId}/evidences"},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		_, pattern := mux.Handler(req)
		if pattern != tc.want {
			t.Errorf("%s %s matched %q, want %q", tc.method, tc.path, pattern, tc.want)
		}
	}
	// Wrong methods must not resolve to a handler.
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/api/vulnhub/evidences/e1"},
		{http.MethodGet, "/api/vulnhub/vulns/v1/evidences/extra"},
		{http.MethodGet, "/api/vulnhub/evidences/e1/extra"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if _, pattern := mux.Handler(req); pattern != "" {
			t.Errorf("%s %s unexpectedly matched %q", tc.method, tc.path, pattern)
		}
	}
	// The evidence hook must coexist with the pre-existing VulnHub routes and
	// the other parity hooks. registerVulnhub now wires registerVulnhubEvidence
	// itself, so the combined mux calls only registerVulnhub (never both).
	combined := http.NewServeMux()
	s.registerVulnhub(combined)
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if _, pattern := combined.Handler(req); pattern != tc.want {
			t.Errorf("combined mux: %s %s matched %q, want %q", tc.method, tc.path, pattern, tc.want)
		}
	}
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/vulnhub/status"},
		{http.MethodGet, "/api/vulnhub/retest/pending"},
		{http.MethodPost, "/api/exploration/findings/7/vulnhub/submit"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if _, pattern := combined.Handler(req); pattern == "" {
			t.Errorf("pre-existing route %s %s disappeared", tc.method, tc.path)
		}
	}
}

func TestVulnhubEvidenceHandlersListGetAndVulnList(t *testing.T) {
	api := newFakeVulnhubEvidenceAPI()
	api.listResult = &vulnhub.EvidenceList{
		Items: []vulnhub.EvidenceDetail{{ID: "e1", ProjectID: "p1", Filename: "a.png"}}, Total: 1, Page: 1, PageSize: 50,
	}
	api.seedEvidence("e1", "p1")
	api.seedEvidence("e2", "p2")
	api.seedTarget("vuln", "v1", "p1")
	api.vulnList = &vulnhub.EvidenceList{Items: []vulnhub.EvidenceDetail{{ID: "e1", ProjectID: "p1"}}, Total: 1}
	es := newTestVulnhubEvidenceService(api, newMemVulnhubStore(), testVulnhubConfig())
	s := &Server{}

	// GET list: envelope + forwarded filters.
	req := httptest.NewRequest(http.MethodGet, "/api/vulnhub/evidences?projectId=p1&page=1&pageSize=50&kind=http&q=login", nil)
	rec := httptest.NewRecorder()
	s.handleVulnhubEvidenceList(rec, req, evidenceFactoryFor(es))
	if rec.Code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", rec.Code, rec.Body.String())
	}
	var listBody struct {
		OK        bool                     `json:"ok"`
		ProjectID string                   `json:"project_id"`
		Items     []vulnhub.EvidenceDetail `json:"items"`
		Total     int                      `json:"total"`
		Page      int                      `json:"page"`
		PageSize  int                      `json:"pageSize"`
	}
	decodeVulnhubEvidenceTestJSON(t, rec, &listBody)
	if !listBody.OK || listBody.ProjectID != "p1" || listBody.Total != 1 || listBody.Page != 1 || listBody.PageSize != 50 || len(listBody.Items) != 1 {
		t.Fatalf("list body = %+v", listBody)
	}
	if api.listFilter.Page != 1 || api.listFilter.PageSize != 50 || api.listFilter.Kind != "http" || api.listFilter.Q != "login" {
		t.Fatalf("list filter = %+v", api.listFilter)
	}

	// Bad query is rejected before the factory is called.
	factoryCalled := false
	req = httptest.NewRequest(http.MethodGet, "/api/vulnhub/evidences?projectId=p1&page=abc", nil)
	rec = httptest.NewRecorder()
	s.handleVulnhubEvidenceList(rec, req, func() (*vulnhubEvidenceService, error) {
		factoryCalled = true
		return es, nil
	})
	if rec.Code != http.StatusBadRequest || factoryCalled {
		t.Fatalf("bad query: status=%d factory=%v body=%s", rec.Code, factoryCalled, rec.Body.String())
	}
	var errBody map[string]any
	decodeVulnhubEvidenceTestJSON(t, rec, &errBody)
	if errBody["code"] != "BAD_QUERY" || errBody["error"] == "" {
		t.Fatalf("bad query body = %v", errBody)
	}

	// GET detail.
	req = httptest.NewRequest(http.MethodGet, "/api/vulnhub/evidences/e1", nil)
	req.SetPathValue("id", "e1")
	rec = httptest.NewRecorder()
	s.handleVulnhubEvidenceGet(rec, req, evidenceFactoryFor(es))
	if rec.Code != http.StatusOK {
		t.Fatalf("get status=%d body=%s", rec.Code, rec.Body.String())
	}
	var getBody struct {
		OK        bool                    `json:"ok"`
		ProjectID string                  `json:"project_id"`
		Evidence  *vulnhub.EvidenceDetail `json:"evidence"`
	}
	decodeVulnhubEvidenceTestJSON(t, rec, &getBody)
	if !getBody.OK || getBody.ProjectID != "p1" || getBody.Evidence == nil || getBody.Evidence.ID != "e1" {
		t.Fatalf("get body = %+v", getBody)
	}

	// GET detail of a foreign-project evidence => 403 ARTEX_PROJECT_DENIED.
	req = httptest.NewRequest(http.MethodGet, "/api/vulnhub/evidences/e2", nil)
	req.SetPathValue("id", "e2")
	rec = httptest.NewRecorder()
	s.handleVulnhubEvidenceGet(rec, req, evidenceFactoryFor(es))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("foreign get status=%d body=%s", rec.Code, rec.Body.String())
	}
	errBody = nil
	decodeVulnhubEvidenceTestJSON(t, rec, &errBody)
	if errBody["code"] != "ARTEX_PROJECT_DENIED" {
		t.Fatalf("foreign get body = %v", errBody)
	}

	// GET vuln evidences.
	req = httptest.NewRequest(http.MethodGet, "/api/vulnhub/vulns/v1/evidences", nil)
	req.SetPathValue("vulnId", "v1")
	rec = httptest.NewRecorder()
	s.handleVulnhubVulnEvidences(rec, req, evidenceFactoryFor(es))
	if rec.Code != http.StatusOK {
		t.Fatalf("vuln evidences status=%d body=%s", rec.Code, rec.Body.String())
	}
	var vulnBody struct {
		OK        bool                     `json:"ok"`
		VulnID    string                   `json:"vuln_id"`
		ProjectID string                   `json:"project_id"`
		Items     []vulnhub.EvidenceDetail `json:"items"`
		Total     int                      `json:"total"`
	}
	decodeVulnhubEvidenceTestJSON(t, rec, &vulnBody)
	if !vulnBody.OK || vulnBody.VulnID != "v1" || vulnBody.ProjectID != "p1" || vulnBody.Total != 1 || len(vulnBody.Items) != 1 {
		t.Fatalf("vuln evidences body = %+v", vulnBody)
	}

	// Factory failure => 503 VULNHUB_NOT_CONFIGURED.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/vulnhub/evidences", nil)
	s.handleVulnhubEvidenceList(rec, req, func() (*vulnhubEvidenceService, error) { return nil, errors.New("VulnHub 未配置") })
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unavailable status=%d body=%s", rec.Code, rec.Body.String())
	}
	errBody = nil
	decodeVulnhubEvidenceTestJSON(t, rec, &errBody)
	if errBody["code"] != "VULNHUB_NOT_CONFIGURED" {
		t.Fatalf("unavailable body = %v", errBody)
	}
}

func TestVulnhubEvidenceHandlersUploadSignedURLAttachUpdate(t *testing.T) {
	api := newFakeVulnhubEvidenceAPI()
	api.seedEvidence("e1", "p1")
	api.seedTarget("vuln", "v1", "p1")
	api.attachRes = json.RawMessage(`{"id":"e1","projectId":"p1","vulnId":"v1","sortOrder":0,"linked":true}`)
	api.signedRes = &vulnhub.SignedEvidenceURLResult{Items: []vulnhub.SignedEvidenceURL{
		{Path: "/uploads/o1/p1/ab/x.png", URL: "/uploads/o1/p1/ab/x.png?sig=abc&exp=1790000000", ExpiresAt: "2026-12-23T12:05:00.000Z", EvidenceID: "e1"},
	}}
	api.vulnList = &vulnhub.EvidenceList{Items: []vulnhub.EvidenceDetail{{ID: "e1", ProjectID: "p1"}}, Total: 1}
	es := newTestVulnhubEvidenceService(api, newMemVulnhubStore(), testVulnhubConfig())
	s := &Server{}

	// POST upload base64 => 201 Created + single-evidence convenience field.
	body := `{"projectId":"p1","filename":"shot.png","mime":"image/png","kind":"screenshot","base64":"cG5nLWJ5dGVz"}`
	req := httptest.NewRequest(http.MethodPost, "/api/vulnhub/evidences", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.handleVulnhubEvidenceUpload(rec, req, evidenceFactoryFor(es))
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload status=%d body=%s", rec.Code, rec.Body.String())
	}
	var uploadBody struct {
		OK        bool                     `json:"ok"`
		ProjectID string                   `json:"project_id"`
		Source    string                   `json:"source"`
		Total     int                      `json:"total"`
		Items     []vulnhub.EvidenceDetail `json:"items"`
		Evidence  *vulnhub.EvidenceDetail  `json:"evidence"`
	}
	decodeVulnhubEvidenceTestJSON(t, rec, &uploadBody)
	if !uploadBody.OK || uploadBody.ProjectID != "p1" || uploadBody.Source != "base64" || uploadBody.Total != 1 ||
		uploadBody.Evidence == nil || uploadBody.Evidence.ID != "ev1" || len(uploadBody.Items) != 1 {
		t.Fatalf("upload body = %+v", uploadBody)
	}

	// POST upload from a local finding => finding_id/proof_index envelope.
	req = httptest.NewRequest(http.MethodPost, "/api/vulnhub/evidences", strings.NewReader(`{"findingId":7}`))
	rec = httptest.NewRecorder()
	s.handleVulnhubEvidenceUpload(rec, req, evidenceFactoryFor(es))
	if rec.Code != http.StatusCreated {
		t.Fatalf("finding upload status=%d body=%s", rec.Code, rec.Body.String())
	}
	var findingBody struct {
		OK         bool                    `json:"ok"`
		ProjectID  string                  `json:"project_id"`
		Source     string                  `json:"source"`
		FindingID  int64                   `json:"finding_id"`
		ProofIndex *int                    `json:"proof_index"`
		Total      int                     `json:"total"`
		Evidence   *vulnhub.EvidenceDetail `json:"evidence"`
	}
	decodeVulnhubEvidenceTestJSON(t, rec, &findingBody)
	if !findingBody.OK || findingBody.Source != "finding" || findingBody.FindingID != 7 || findingBody.ProofIndex == nil ||
		*findingBody.ProofIndex != 0 || findingBody.Total != 1 || findingBody.Evidence == nil || findingBody.Evidence.ID != "ev2" {
		t.Fatalf("finding upload body = %+v", findingBody)
	}

	// Malformed / empty JSON => 400 BAD_JSON.
	for _, raw := range []string{`{`, ``, `{"projectId":"p1"} trailing`} {
		req = httptest.NewRequest(http.MethodPost, "/api/vulnhub/evidences", strings.NewReader(raw))
		rec = httptest.NewRecorder()
		s.handleVulnhubEvidenceUpload(rec, req, evidenceFactoryFor(es))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad body %q status=%d body=%s", raw, rec.Code, rec.Body.String())
		}
		var m map[string]any
		decodeVulnhubEvidenceTestJSON(t, rec, &m)
		if m["code"] != "BAD_JSON" {
			t.Fatalf("bad body %q = %v", raw, m)
		}
	}

	// POST signed-url => absolute platform URL + relativeUrl.
	req = httptest.NewRequest(http.MethodPost, "/api/vulnhub/evidences/signed-url",
		strings.NewReader(`{"paths":["/uploads/o1/p1/ab/x.png"],"evidenceIds":["e1"]}`))
	rec = httptest.NewRecorder()
	s.handleVulnhubEvidenceSignedURLs(rec, req, evidenceFactoryFor(es))
	if rec.Code != http.StatusOK {
		t.Fatalf("signed-url status=%d body=%s", rec.Code, rec.Body.String())
	}
	var signedBody struct {
		OK         bool                        `json:"ok"`
		Items      []vulnhub.SignedEvidenceURL `json:"items"`
		Total      int                         `json:"total"`
		ProjectIDs []string                    `json:"project_ids"`
	}
	decodeVulnhubEvidenceTestJSON(t, rec, &signedBody)
	if !signedBody.OK || signedBody.Total != 1 || len(signedBody.Items) != 1 ||
		signedBody.Items[0].URL != "https://vh.example/uploads/o1/p1/ab/x.png?sig=abc&exp=1790000000" ||
		signedBody.Items[0].RelativeURL == "" || len(signedBody.ProjectIDs) != 1 || signedBody.ProjectIDs[0] != "p1" {
		t.Fatalf("signed-url body = %+v", signedBody)
	}

	// POST attach => receipt with the raw platform response embedded as an object.
	req = httptest.NewRequest(http.MethodPost, "/api/vulnhub/evidences/attach",
		strings.NewReader(`{"targetType":"vuln","targetId":"v1","evidenceId":"e1"}`))
	rec = httptest.NewRecorder()
	s.handleVulnhubEvidenceAttach(rec, req, evidenceFactoryFor(es))
	if rec.Code != http.StatusOK {
		t.Fatalf("attach status=%d body=%s", rec.Code, rec.Body.String())
	}
	var attachBody struct {
		OK         bool           `json:"ok"`
		TargetType string         `json:"targetType"`
		TargetID   string         `json:"targetId"`
		EvidenceID string         `json:"evidenceId"`
		ProjectID  string         `json:"project_id"`
		Response   map[string]any `json:"response"`
	}
	decodeVulnhubEvidenceTestJSON(t, rec, &attachBody)
	if !attachBody.OK || attachBody.TargetType != "vuln" || attachBody.TargetID != "v1" || attachBody.EvidenceID != "e1" ||
		attachBody.ProjectID != "p1" || attachBody.Response["linked"] != true || attachBody.Response["id"] != "e1" {
		t.Fatalf("attach body = %+v", attachBody)
	}

	// PATCH update.
	req = httptest.NewRequest(http.MethodPatch, "/api/vulnhub/evidences/e1", strings.NewReader(`{"caption":"更新说明"}`))
	req.SetPathValue("id", "e1")
	rec = httptest.NewRecorder()
	s.handleVulnhubEvidenceUpdate(rec, req, evidenceFactoryFor(es))
	if rec.Code != http.StatusOK {
		t.Fatalf("update status=%d body=%s", rec.Code, rec.Body.String())
	}
	var updateBody struct {
		OK       bool                    `json:"ok"`
		Evidence *vulnhub.EvidenceDetail `json:"evidence"`
	}
	decodeVulnhubEvidenceTestJSON(t, rec, &updateBody)
	if !updateBody.OK || updateBody.Evidence == nil || updateBody.Evidence.Caption == nil || *updateBody.Evidence.Caption != "更新说明" {
		t.Fatalf("update body = %+v", updateBody)
	}
}

func TestVulnhubEvidenceHandler401Envelope(t *testing.T) {
	api := newFakeVulnhubEvidenceAPI()
	api.uploadErr = &vulnhub.APIError{Status: http.StatusUnauthorized, Code: "ARTEX_KEY_REVOKED", Message: "revoked"}
	store := newMemVulnhubStore()
	es := newTestVulnhubEvidenceService(api, store, testVulnhubConfig())
	s := &Server{}

	req := httptest.NewRequest(http.MethodPost, "/api/vulnhub/evidences", strings.NewReader(`{"base64":"aGVsbG8=","filename":"hello.txt","mime":"text/plain"}`))
	rec := httptest.NewRecorder()
	s.handleVulnhubEvidenceUpload(rec, req, evidenceFactoryFor(es))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("401 upload status=%d body=%s", rec.Code, rec.Body.String())
	}
	var body struct {
		Error    string `json:"error"`
		Code     string `json:"code"`
		Halted   bool   `json:"halted"`
		Upstream int    `json:"upstream_status"`
	}
	decodeVulnhubEvidenceTestJSON(t, rec, &body)
	if body.Code != "ARTEX_KEY_REVOKED" || !body.Halted || body.Upstream != http.StatusUnauthorized || body.Error == "" {
		t.Fatalf("401 body = %+v", body)
	}
	if store.halt == nil {
		t.Fatal("401 handler did not persist halt")
	}

	// Next write => 409 VULNHUB_HALTED, halted=true.
	req = httptest.NewRequest(http.MethodPost, "/api/vulnhub/evidences", strings.NewReader(`{"base64":"aGVsbG8=","filename":"hello.txt","mime":"text/plain"}`))
	rec = httptest.NewRecorder()
	s.handleVulnhubEvidenceUpload(rec, req, evidenceFactoryFor(es))
	if rec.Code != http.StatusConflict {
		t.Fatalf("halted upload status=%d body=%s", rec.Code, rec.Body.String())
	}
	var haltedBody map[string]any
	decodeVulnhubEvidenceTestJSON(t, rec, &haltedBody)
	if haltedBody["code"] != "VULNHUB_HALTED" || haltedBody["halted"] != true {
		t.Fatalf("halted body = %v", haltedBody)
	}
}
