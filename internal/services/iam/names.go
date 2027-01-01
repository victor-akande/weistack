package iam

import "context"

// Names returns the names of every account's users and agencies, among them
// the agents'.
func (s *Service) Names(ctx context.Context) (users, agencies []string, err error) {
	for _, a := range s.dir.Accounts() {
		ctx := withAccount(ctx, a)
		us, err := s.users(ctx).List(ctx, nil)
		if err != nil {
			return nil, nil, err
		}
		for _, u := range us {
			users = append(users, u.Name)
		}
		as, err := s.agencies(ctx).List(ctx, nil)
		if err != nil {
			return nil, nil, err
		}
		for _, a := range as {
			agencies = append(agencies, a.Name)
		}
	}
	return users, agencies, nil
}
