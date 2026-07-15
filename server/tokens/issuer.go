package tokens

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"time"

	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/storage"
)

// Issuer turns an Authorization into signed tokens. It mints access and ID
// tokens (see idtoken.go) and owns a RefreshStore for refresh-token persistence.
// The low-level cryptographic signer (signer.Signer) is an injected dependency.
type Issuer struct {
	storage          storage.Storage
	signer           signer.Signer
	issuerURL        url.URL
	idTokensValidFor time.Duration
	now              func() time.Time
	logger           *slog.Logger

	// Refresh persists and rotates refresh tokens.
	Refresh *RefreshStore
}

// NewIssuer wires an issuer from the shared dependencies.
func NewIssuer(storage storage.Storage, sig signer.Signer, issuerURL url.URL, idTokensValidFor time.Duration, now func() time.Time, logger *slog.Logger) *Issuer {
	return &Issuer{
		storage:          storage,
		signer:           sig,
		issuerURL:        issuerURL,
		idTokensValidFor: idTokensValidFor,
		now:              now,
		logger:           logger,
		Refresh:          NewRefreshStore(storage, now, logger),
	}
}

// Issue mints an access and ID token for the authorization, and a refresh token
// when withRefresh is true. Whether a refresh token is wanted (connector support,
// grant-type policy, offline_access scope) is a grant decision, so the caller
// passes it in.
func (i *Issuer) Issue(ctx context.Context, auth Authorization, withRefresh bool) (TokenSet, error) {
	accessToken, _, err := i.SignAccessToken(ctx, auth)
	if err != nil {
		return TokenSet{}, fmt.Errorf("create access token: %w", err)
	}

	idToken, expiry, err := i.SignIDToken(ctx, auth, accessToken, "")
	if err != nil {
		return TokenSet{}, fmt.Errorf("create id token: %w", err)
	}

	ts := TokenSet{AccessToken: accessToken, IDToken: idToken, Expiry: expiry}

	if withRefresh {
		ts.RefreshToken, err = i.Refresh.Create(ctx, auth)
		if err != nil {
			return TokenSet{}, fmt.Errorf("create refresh token: %w", err)
		}
	}
	return ts, nil
}
