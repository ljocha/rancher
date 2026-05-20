package requests

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/golang-jwt/jwt/v5"
	"github.com/pkg/errors"
	apiv3 "github.com/rancher/rancher/pkg/apis/management.cattle.io/v3"
	"github.com/rancher/rancher/pkg/auth/accessor"
	"github.com/rancher/rancher/pkg/auth/providers/common"
	baseoidc "github.com/rancher/rancher/pkg/auth/providers/oidc"
	"github.com/rancher/rancher/pkg/auth/tokens"
	v3 "github.com/rancher/rancher/pkg/generated/norman/management.cattle.io/v3"
	"github.com/rancher/rancher/pkg/user"
	"github.com/sirupsen/logrus"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// externalJWTAuthenticator handles authentication of externally issued JWT tokens.
type externalJWTAuthenticator struct {
	ctx         context.Context
	authConfigs v3.AuthConfigInterface
	userMGR     user.Manager
	tokenMgr    *tokens.Manager
	userAttribute v3.UserAttributeInterface
}

// newExternalJWTAuthenticator creates a new external JWT authenticator.
func newExternalJWTAuthenticator(
	ctx context.Context,
	authConfigs v3.AuthConfigInterface,
	userMGR user.Manager,
	tokenMgr *tokens.Manager,
	userAttribute v3.UserAttributeInterface,
) *externalJWTAuthenticator {
	return &externalJWTAuthenticator{
		ctx:           ctx,
		authConfigs:   authConfigs,
		userMGR:       userMGR,
		tokenMgr:      tokenMgr,
		userAttribute: userAttribute,
	}
}

// ValidateAndExchange validates an external JWT token and creates a Rancher-native token.
// It returns the bearer token string (tokenName:tokenKey).
func (e *externalJWTAuthenticator) ValidateAndExchange(jwtToken string, req *http.Request) (string, error) {
	// Parse the JWT without verification to get the issuer
	var parser jwt.Parser
	claims := jwt.MapClaims{}
	_, _, err := parser.ParseUnverified(jwtToken, claims)
	if err != nil {
		return "", fmt.Errorf("failed to parse JWT: %w", err)
	}

	// Extract issuer from the JWT
	issuer, ok := claims["iss"].(string)
	if !ok {
		return "", fmt.Errorf("JWT missing 'iss' claim")
	}

	// Find matching OIDC config by issuer
	oidcConfig, err := e.findOIDCConfigByIssuer(issuer)
	if err != nil {
		return "", fmt.Errorf("no OIDC config found for issuer %q: %w", issuer, err)
	}

	// Check if external JWT acceptance is enabled
	if !oidcConfig.AcceptExternalJWT {
		return "", fmt.Errorf("external JWT authentication is not enabled for issuer %q", issuer)
	}

	// Verify the JWT using the OIDC provider
	provider, err := baseoidc.GetOIDCProviderForConfig(e.ctx, oidcConfig)
	if err != nil {
		return "", fmt.Errorf("failed to create OIDC provider: %w", err)
	}

	verifier := provider.Verifier(&oidc.Config{
		ClientID: oidcConfig.ClientID,
	})

	idToken, err := verifier.Verify(e.ctx, jwtToken)
	if err != nil {
		return "", fmt.Errorf("failed to verify JWT: %w", err)
	}

	// Extract claims
	var tokenClaims map[string]interface{}
	if err := idToken.Claims(&tokenClaims); err != nil {
		return "", fmt.Errorf("failed to parse JWT claims: %w", err)
	}

	// Get user identifier from configured claim or default to "sub"
	userClaim := oidcConfig.ExternalJWTUserClaim
	if userClaim == "" {
		userClaim = "sub"
	}

	externalID, ok := tokenClaims[userClaim].(string)
	if !ok {
		return "", fmt.Errorf("JWT claim %q not found or not a string", userClaim)
	}

	// Determine the provider name based on the config type
	providerName := "genericoidc"
	if oidcConfig.Type == "oidcConfig" {
		providerName = "oidc"
	} else if oidcConfig.Type == "keycloakOIDCConfig" {
		providerName = "keycloakoidc"
	}

	// Create user principal
	email, _ := tokenClaims["email"].(string)
	name, _ := tokenClaims["name"].(string)

	userPrincipal := apiv3.Principal{
		ObjectMeta:    metav1.ObjectMeta{Name: providerName + "_user://" + externalID},
		DisplayName:   name,
		LoginName:     email,
		PrincipalType: "user",
		Provider:      providerName,
		Me:            true,
	}

	// Ensure user exists in Rancher
	displayName := name
	if displayName == "" {
		displayName = email
	}
	if displayName == "" {
		displayName = externalID
	}

	rancherUser, err := e.userMGR.EnsureUser(providerName+"_user://"+externalID, displayName)
	if err != nil {
		return "", fmt.Errorf("failed to ensure user: %w", err)
	}

	// Check if user is enabled
	if rancherUser.Enabled != nil && !*rancherUser.Enabled {
		return "", errors.New("user is disabled")
	}

	// Create group principals from groups claim
	var groupPrincipals []apiv3.Principal
	if groups, ok := tokenClaims["groups"].([]interface{}); ok {
		for _, g := range groups {
			if groupName, ok := g.(string); ok {
				groupPrincipals = append(groupPrincipals, apiv3.Principal{
					ObjectMeta:    metav1.ObjectMeta{Name: providerName + "_group://" + groupName},
					DisplayName:   groupName,
					Provider:      providerName,
					PrincipalType: "group",
					MemberOf:      true,
				})
			}
		}
	}

	// Update user attributes
	userExtraInfo := map[string][]string{
		common.UserAttributePrincipalID: {providerName + "_user://" + externalID},
	}
	if email != "" {
		userExtraInfo[common.UserAttributeUserName] = []string{email}
	}

	_, err = e.userAttribute.Create(&v3.UserAttribute{
		UserName:        rancherUser.Name,
		GroupPrincipals: map[string]apiv3.Principals{providerName: {Items: groupPrincipals}},
		ExtraByProvider: map[string]map[string][]string{providerName: userExtraInfo},
	})
	if err != nil && !strings.Contains(err.Error(), "already exists") {
		logrus.Warnf("Failed to create user attribute: %v", err)
	}

	// Create Rancher token
	tokenObj, tokenKey, err := e.tokenMgr.NewLoginToken(
		rancherUser.Name,
		userPrincipal,
		groupPrincipals,
		"", // No provider token for external JWT
		0,  // Default TTL
		"Token via external JWT",
	)
	if err != nil {
		return "", fmt.Errorf("failed to create login token: %w", err)
	}

	bearerToken := tokenObj.Name + ":" + tokenKey
	logrus.Debugf("Created Rancher token for user %s via external JWT authentication", rancherUser.Name)

	return bearerToken, nil
}

// findOIDCConfigByIssuer finds an OIDC configuration that matches the given issuer URL.
func (e *externalJWTAuthenticator) findOIDCConfigByIssuer(issuer string) (*apiv3.OIDCConfig, error) {
	providers := []string{"genericoidc", "oidc", "keycloakoidc"}

	for _, provider := range providers {
		authConfigObj, err := e.authConfigs.ObjectClient().UnstructuredClient().Get(provider, metav1.GetOptions{})
		if err != nil {
			continue
		}

		u, ok := authConfigObj.(runtime.Unstructured)
		if !ok {
			continue
		}

		data := u.UnstructuredContent()

		// Convert to OIDCConfig
		var oidcConfig apiv3.OIDCConfig
		jsonData, err := json.Marshal(data)
		if err != nil {
			continue
		}
		if err := json.Unmarshal(jsonData, &oidcConfig); err != nil {
			continue
		}

		if oidcConfig.Issuer == issuer {
			return &oidcConfig, nil
		}
	}

	return nil, fmt.Errorf("no OIDC config found with issuer %q", issuer)
}

// getTokenAccessorFromExternalJWT validates an external JWT and returns a token accessor.
func (e *externalJWTAuthenticator) getTokenAccessorFromExternalJWT(jwtToken string, req *http.Request) (accessor.TokenAccessor, error) {
	bearerToken, err := e.ValidateAndExchange(jwtToken, req)
	if err != nil {
		return nil, err
	}

	// Parse the created Rancher token to return as accessor
	tokenName, tokenKey := tokens.SplitTokenParts(bearerToken)
	if tokenName == "" || tokenKey == "" {
		return nil, errors.New("failed to parse created token")
	}

	// Look up the token to return as accessor
	storedToken, _, err := e.tokenMgr.GetToken(bearerToken)
	if err != nil {
		return nil, fmt.Errorf("failed to get created token: %w", err)
	}

	return storedToken, nil
}
