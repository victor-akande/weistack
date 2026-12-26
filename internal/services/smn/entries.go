package smn

import (
	"context"
	"errors"

	"github.com/victor-akande/weistack/internal/core/approval"
)

// TopicEntry is the entry of a topic that a call on the target of uses,
// for the listers of other services. The call names it by its topic_urn,
// and another topic can take that name: the entry has the topic's ID. ok
// is false when the project has none such. It takes no lock.
func (s *Service) TopicEntry(ctx context.Context, w approval.Where, topicURN, of string) (entry approval.Target, ok bool, err error) {
	tp, err := s.resolveTopicByURN(ctx, Tenant{Region: w.Region, ProjectID: w.ProjectID}, topicURN)
	if errors.Is(err, errTopicNotFound) || errors.Is(err, errTopicURNInvalid) {
		return approval.Target{}, false, nil
	}
	if err != nil {
		return approval.Target{}, false, err
	}
	return approval.Target{
		URN: TopicResourceURN(w.Region, w.AccountID, tp.ID), Of: of, Effect: approval.EffectUses, ID: tp.ID, Name: "topic " + tp.Name,
	}, true, nil
}
