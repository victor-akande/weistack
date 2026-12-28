package cts

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

// Key event notifications (API reference, "Key Event Notification
// Management"). They are stored and listed; nothing is sent until
// WeiStack emulates SMN (D6). Huawei documents no error code of its own
// for notifications, so every refusal is 400 CTS.0003, and deleting IDs
// that do not exist succeeds.

const (
	kindNotification = "cts.notification"

	actionCreateNotification = "cts:notification:create"
	actionUpdateNotification = "cts:notification:update"
	actionDeleteNotification = "cts:notification:delete"
)

// Limits (user guide, "Configuring Key Event Notifications"; the SDK's
// model comments).
const (
	maxNotifications   = 100
	maxNotificationOps = 1000 // trace names across a customized notification
	maxNotifyServices  = 100
	maxNotifyGroups    = 10
	maxNotifyUsers     = 50
	maxFilterRules     = 6

	operationComplete   = "complete"
	operationCustomized = "customized"

	notificationSMN = "smn"
	notificationFun = "fun"

	conditionAnd = "AND"
	conditionOr  = "OR"
)

// notificationNameRE is the console's rule: letters, digits and _, up to
// 64 characters.
var notificationNameRE = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)

// filterRuleRE is a filter rule, "field op value" (SDK model Filter).
var filterRuleRE = regexp.MustCompile(`^(api_version|code|trace_rating|trace_type|resource_id|resource_name) (!=|=) (.+)$`)

var apiVersionValueRE = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,64}$`)

// notification is a stored key event notification. Field names are
// frozen.
type notification struct {
	ID            string              `json:"id"`
	Name          string              `json:"name"`
	OperationType string              `json:"operation_type"`
	Operations    []notifyOperation   `json:"operations,omitempty"`
	Users         []notificationUsers `json:"users,omitempty"`
	Status        string              `json:"status"`
	TopicID       string              `json:"topic_id,omitempty"`
	Filter        *notifyFilter       `json:"filter,omitempty"`
	AgencyName    string              `json:"agency_name,omitempty"`
	ProjectID     string              `json:"project_id"`
	Region        string              `json:"region"`
	DomainID      string              `json:"domain_id"`
	Created       time.Time           `json:"created"`
}

// notifyOperation mirrors the SDK model Operations.
type notifyOperation struct {
	ServiceType  string   `json:"service_type"`
	ResourceType string   `json:"resource_type"`
	TraceNames   []string `json:"trace_names"`
}

// notificationUsers mirrors the SDK model NotificationUsers.
type notificationUsers struct {
	UserGroup string   `json:"user_group"`
	UserList  []string `json:"user_list"`
}

// notifyFilter mirrors the SDK model Filter.
type notifyFilter struct {
	Condition       string   `json:"condition"`
	IsSupportFilter bool     `json:"is_support_filter"`
	Rule            []string `json:"rule"`
}

// notificationType is where a notification is listed: fun for a
// FunctionGraph URN, smn otherwise (an empty topic included, as
// Terraform reads every notification under smn).
func notificationType(topic string) string {
	if strings.HasPrefix(topic, "urn:fss:") {
		return notificationFun
	}
	return notificationSMN
}

// notificationView mirrors the SDK model NotificationsResponseBody.
type notificationView struct {
	NotificationID   string              `json:"notification_id"`
	NotificationName string              `json:"notification_name"`
	OperationType    string              `json:"operation_type"`
	Operations       []notifyOperation   `json:"operations"`
	NotifyUserList   []notificationUsers `json:"notify_user_list"`
	Status           string              `json:"status"`
	TopicID          string              `json:"topic_id,omitempty"`
	NotificationType string              `json:"notification_type"`
	ProjectID        string              `json:"project_id"`
	CreateTime       int64               `json:"create_time"`
	Filter           *notifyFilter       `json:"filter,omitempty"`
	AgencyName       string              `json:"agency_name,omitempty"`
}

func notificationViewOf(n *notification) notificationView {
	v := notificationView{
		NotificationID: n.ID, NotificationName: n.Name, OperationType: n.OperationType,
		Operations: n.Operations, NotifyUserList: n.Users, Status: n.Status, TopicID: n.TopicID,
		NotificationType: notificationType(n.TopicID), ProjectID: n.ProjectID, CreateTime: n.Created.UnixMilli(),
		Filter: n.Filter, AgencyName: n.AgencyName,
	}
	if v.Operations == nil {
		v.Operations = []notifyOperation{}
	}
	if v.NotifyUserList == nil {
		v.NotifyUserList = []notificationUsers{}
	}
	return v
}

func (s *Service) notifications(t tenant) store.Collection[notification] {
	return store.Of[notification](s.store, store.Scope{Region: t.Region, ProjectID: t.ProjectID, Kind: kindNotification})
}

// notificationBody is the create and update body (SDK
// CreateNotificationRequestBody, UpdateNotificationRequestBody).
type notificationBody struct {
	NotificationID   *string             `json:"notification_id"`
	NotificationName *string             `json:"notification_name"`
	OperationType    *string             `json:"operation_type"`
	Operations       []notifyOperation   `json:"operations"`
	NotifyUserList   []notificationUsers `json:"notify_user_list"`
	Status           *string             `json:"status"`
	TopicID          *string             `json:"topic_id"`
	Filter           *notifyFilter       `json:"filter"`
	AgencyName       *string             `json:"agency_name"`
}

// fill checks b and sets the notification's fields from it. Every field
// is the body's: an update replaces the notification, as Terraform sends
// it whole.
func (b *notificationBody) fill(n *notification) error {
	if b.NotificationName == nil || !notificationNameRE.MatchString(*b.NotificationName) {
		return invalid("notification_name is 1 to 64 letters, digits or underscores")
	}
	if b.OperationType == nil || (*b.OperationType != operationComplete && *b.OperationType != operationCustomized) {
		return invalid("operation_type is complete or customized")
	}
	if err := checkOperations(*b.OperationType, b.Operations); err != nil {
		return err
	}
	if err := checkUsers(b.NotifyUserList); err != nil {
		return err
	}
	topic := ""
	if b.TopicID != nil {
		topic = *b.TopicID
	}
	if topic != "" && !strings.HasPrefix(topic, "urn:smn:") && !strings.HasPrefix(topic, "urn:fss:") {
		return invalid("topic_id is an SMN topic URN (urn:smn:...) or a FunctionGraph function URN (urn:fss:...)")
	}
	if b.Filter != nil {
		if err := checkFilter(b.Filter); err != nil {
			return err
		}
	}
	agency := ""
	if b.AgencyName != nil {
		if agency = *b.AgencyName; agency != "" && agency != agencyName {
			return invalid("agency_name is " + agencyName)
		}
	}
	n.Name, n.OperationType, n.TopicID, n.AgencyName = *b.NotificationName, *b.OperationType, topic, agency
	n.Operations = slices.Clone(b.Operations)
	n.Users = slices.Clone(b.NotifyUserList)
	n.Filter = nil
	if b.Filter != nil {
		f := *b.Filter
		f.Rule = slices.Clone(f.Rule)
		n.Filter = &f
	}
	return nil
}

func checkOperations(typ string, ops []notifyOperation) error {
	if typ == operationCustomized && len(ops) == 0 {
		return invalid("a customized notification lists its operations")
	}
	names, services := 0, map[string]bool{}
	for _, op := range ops {
		if op.ServiceType == "" || op.ResourceType == "" || len(op.TraceNames) == 0 {
			return invalid("each operation has service_type, resource_type and trace_names")
		}
		if slices.Contains(op.TraceNames, "") {
			return invalid("trace_names holds an empty name")
		}
		names += len(op.TraceNames)
		services[op.ServiceType] = true
	}
	if names > maxNotificationOps || len(services) > maxNotifyServices {
		return invalid("a notification follows at most 1000 operations of 100 services")
	}
	return nil
}

func checkUsers(groups []notificationUsers) error {
	users := 0
	for _, g := range groups {
		if g.UserGroup == "" {
			return invalid("each notify_user_list item has a user_group")
		}
		if slices.Contains(g.UserList, "") {
			return invalid("user_list holds an empty name")
		}
		users += len(g.UserList)
	}
	if len(groups) > maxNotifyGroups || users > maxNotifyUsers {
		return invalid("notify_user_list holds at most 50 users of 10 groups")
	}
	return nil
}

func checkFilter(f *notifyFilter) error {
	if f.Condition != conditionAnd && f.Condition != conditionOr {
		return invalid("filter.condition is AND or OR")
	}
	if len(f.Rule) == 0 || len(f.Rule) > maxFilterRules {
		return invalid("filter.rule holds 1 to 6 rules")
	}
	for _, rule := range f.Rule {
		m := filterRuleRE.FindStringSubmatch(rule)
		if m == nil {
			return invalid(`each filter rule is "field = value" or "field != value", the field one of api_version, code, ` +
				"trace_rating, trace_type, resource_id or resource_name")
		}
		field, value := m[1], m[3]
		n := utf8.RuneCountInString(value)
		ok := true
		switch field {
		case "api_version":
			ok = apiVersionValueRE.MatchString(value)
		case "code", "resource_name":
			ok = n <= 256
		case "resource_id":
			ok = n <= 350
		case "trace_rating":
			ok = slices.Contains([]string{"normal", "warning", "incident"}, value)
		case "trace_type":
			ok = slices.Contains([]string{"ConsoleAction", "ApiCall", "SystemAction"}, value)
		}
		if !ok {
			return invalid("the filter rule " + rule + " has a value its field does not allow")
		}
	}
	return nil
}

// checkNotifications checks the action on the notifications the request
// names.
func checkNotifications(r *http.Request, action string, ids ...string) error {
	return checkEach(r, action, notificationResource, ids...)
}

// notificationIDRE is the form of the IDs that notifications get.
var notificationIDRE = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// auditNotification names, in the request's audit event, the notification
// that the caller sent the ID of. Anything else that was sent is left out: it
// may be of any size, and nothing has been checked yet.
func auditNotification(ctx context.Context, id string) {
	if notificationIDRE.MatchString(id) {
		reqctx.From(ctx).SetResource(id, "")
	}
}

// planCreateNotification checks a create against what is stored, and
// returns the notification to store, without its ID. It writes nothing and
// takes no lock.
func (s *Service) planCreateNotification(ctx context.Context, t tenant, b *notificationBody) (*notification, error) {
	n := &notification{
		Status: statusEnabled, ProjectID: t.ProjectID, Region: t.Region, DomainID: s.accountID(ctx), Created: s.now().UTC(),
	}
	if err := b.fill(n); err != nil {
		return nil, err
	}
	all, err := s.notifications(t).List(ctx, nil)
	if err != nil {
		return nil, readFailed(err)
	}
	if slices.ContainsFunc(all, func(o notification) bool { return o.Name == n.Name }) {
		return nil, invalid("a notification named " + n.Name + " exists")
	}
	if len(all) >= maxNotifications {
		return nil, invalid("a project has at most 100 key event notifications")
	}
	return n, nil
}

// handleCreateNotification is POST /v3/{project_id}/notifications. A
// new notification is enabled.
func (s *Service) handleCreateNotification(w http.ResponseWriter, r *http.Request, t tenant) error {
	ctx := r.Context()
	var b notificationBody
	if err := httpx.DecodeJSON(r, &b); err != nil {
		return invalid("send a JSON object with notification_name and operation_type")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n, err := s.planCreateNotification(ctx, t, &b)
	if err != nil {
		return err
	}
	if approval.Asked(ctx) {
		entries, err := s.notificationEntries(ctx, s.whereOf(ctx, t), nil, n, "")
		if err != nil {
			return readFailed(err)
		}
		if err := approval.Confirm(ctx, actionCreateNotification, []string{""}, entries); err != nil {
			return err
		}
	}
	n.ID = s.gen.UUID()
	if err := s.notifications(t).Create(ctx, n.ID, *n); err != nil {
		return writeFailed(err)
	}
	reqctx.From(ctx).SetResource(n.ID, n.Name)
	return httpx.WriteJSON(w, http.StatusCreated, notificationViewOf(n))
}

// planUpdateNotification checks an update, and returns the notification it
// names, if there is one, and the one to store in its place. It writes
// nothing and takes no lock.
func (s *Service) planUpdateNotification(ctx context.Context, t tenant, b *notificationBody) (old, n *notification, err error) {
	if b.NotificationID == nil || *b.NotificationID == "" {
		return nil, nil, invalid("notification_id is required")
	}
	if b.Status == nil || (*b.Status != statusEnabled && *b.Status != statusDisabled) {
		return nil, nil, invalid("status is enabled or disabled")
	}
	all, err := s.notifications(t).List(ctx, nil)
	if err != nil {
		return nil, nil, readFailed(err)
	}
	i := slices.IndexFunc(all, func(o notification) bool { return o.ID == *b.NotificationID })
	if i < 0 {
		return nil, nil, invalid("no notification has the ID " + *b.NotificationID)
	}
	old, next := &all[i], all[i]
	if err := b.fill(&next); err != nil {
		return old, nil, err
	}
	if slices.ContainsFunc(all, func(o notification) bool { return o.ID != next.ID && o.Name == next.Name }) {
		return old, nil, invalid("a notification named " + next.Name + " exists")
	}
	next.Status = *b.Status
	return old, &next, nil
}

// handleUpdateNotification is PUT /v3/{project_id}/notifications: the
// notification notification_id names, replaced by the body. The caller
// needs the permission on that ID, whether or not it exists; an ID is
// never used again, so nothing can take its place after the check.
func (s *Service) handleUpdateNotification(w http.ResponseWriter, r *http.Request, t tenant) error {
	ctx := r.Context()
	var b notificationBody
	if err := httpx.DecodeJSON(r, &b); err != nil {
		return cmp.Or(checkNotifications(r, actionUpdateNotification),
			error(invalid("send a JSON object with notification_id, notification_name, operation_type and status")))
	}
	if b.NotificationID == nil || *b.NotificationID == "" {
		return cmp.Or(checkNotifications(r, actionUpdateNotification), error(invalid("notification_id is required")))
	}
	auditNotification(ctx, *b.NotificationID) // denied or not
	if err := checkNotifications(r, actionUpdateNotification, *b.NotificationID); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, n, err := s.planUpdateNotification(ctx, t, &b)
	if old != nil {
		reqctx.From(ctx).SetResource(old.ID, old.Name)
	}
	if err != nil {
		return err
	}
	if approval.Asked(ctx) {
		where := s.whereOf(ctx, t)
		of := NotificationURN(where.Region, where.AccountID, old.ID)
		entries, err := s.notificationEntries(ctx, where, old, n, of)
		if err != nil {
			return readFailed(err)
		}
		if err := approval.Confirm(ctx, actionUpdateNotification, []string{of}, entries); err != nil {
			return err
		}
	}
	if err := s.notifications(t).Put(ctx, n.ID, *n); err != nil {
		return writeFailed(err)
	}
	return httpx.WriteJSON(w, http.StatusOK, notificationViewOf(n))
}

// handleDeleteNotification is DELETE /v3/{project_id}/notifications?
// notification_id=a,b. IDs that name no notification are skipped. The
// caller needs the permission on every ID it names, or nothing is deleted.
func (s *Service) handleDeleteNotification(w http.ResponseWriter, r *http.Request, t tenant) error {
	ctx := r.Context()
	raw := r.URL.Query().Get("notification_id")
	var ids []string
	for _, id := range strings.Split(raw, ",") {
		if id = strings.TrimSpace(id); id != "" {
			ids = append(ids, id)
		}
	}
	if len(ids) == 1 {
		auditNotification(ctx, ids[0]) // denied or not
	}
	if err := checkNotifications(r, actionDeleteNotification, ids...); err != nil {
		return err
	}
	if raw == "" {
		return invalid("notification_id names the notifications to delete, separated by commas")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var victims []notification
	var urns []string
	where := s.whereOf(ctx, t)
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		n, err := s.notifications(t).Get(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return readFailed(err)
		}
		victims = append(victims, n)
		urns = append(urns, NotificationURN(where.Region, where.AccountID, n.ID))
	}
	if len(victims) > 0 {
		if err := approval.Confirm(ctx, actionDeleteNotification, urns, nil); err != nil {
			return err
		}
	}
	for _, n := range victims {
		reqctx.From(ctx).SetResource(n.ID, n.Name)
		if err := s.notifications(t).Delete(ctx, n.ID); err != nil {
			return writeFailed(err)
		}
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// handleListNotifications is GET /v3/{project_id}/notifications/
// {notification_type}?notification_name=: the type's notifications in
// the order they were made, by exact name when one is given.
func (s *Service) handleListNotifications(w http.ResponseWriter, r *http.Request, t tenant) error {
	typ := chi.URLParam(r, "notification_type")
	if typ != notificationSMN && typ != notificationFun {
		return invalid("notification_type is smn or fun")
	}
	name := r.URL.Query().Get("notification_name")
	list, err := s.listNotifications(r.Context(), t, func(n notification) bool {
		return notificationType(n.TopicID) == typ && (name == "" || n.Name == name)
	})
	if err != nil {
		return readFailed(err)
	}
	out := make([]notificationView, 0, len(list))
	for i := range list {
		out = append(out, notificationViewOf(&list[i]))
	}
	return httpx.WriteJSON(w, http.StatusOK, struct {
		Notifications []notificationView `json:"notifications"`
	}{out})
}

func (s *Service) listNotifications(ctx context.Context, t tenant, keep func(notification) bool) ([]notification, error) {
	return s.notifications(t).List(ctx, keep)
}
