package service

import "context"

type tokenRoleContextKey struct{}

// WithTokenRole caps organization authorization to a user token's verified role.
func WithTokenRole(ctx context.Context, role string) context.Context {
	return context.WithValue(ctx, tokenRoleContextKey{}, role)
}

func tokenRoleFromContext(ctx context.Context) (string, bool) {
	role, ok := ctx.Value(tokenRoleContextKey{}).(string)
	return role, ok
}
