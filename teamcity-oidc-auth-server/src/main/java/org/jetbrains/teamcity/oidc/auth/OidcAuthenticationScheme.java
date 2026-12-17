package org.jetbrains.teamcity.oidc.auth;

import java.io.IOException;
import java.net.URLEncoder;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;
import org.jetbrains.teamcity.oidc.OidcConstants;
import org.jetbrains.teamcity.oidc.config.OidcClaimMappingSettings;
import org.jetbrains.teamcity.oidc.config.OidcPluginSettings;
import org.jetbrains.teamcity.oidc.config.OidcPluginSettingsStorage;
import org.jetbrains.teamcity.oidc.oidc.OidcAuthException;
import org.jetbrains.teamcity.oidc.oidc.OidcClient;
import org.jetbrains.teamcity.oidc.oidc.OidcClientException;
import org.jetbrains.teamcity.oidc.oidc.OidcDiscoveryDocument;
import org.jetbrains.teamcity.oidc.oidc.OidcIdTokenClaims;
import org.jetbrains.teamcity.oidc.oidc.OidcIdTokenValidator;
import org.jetbrains.teamcity.oidc.oidc.OidcTokenResponse;
import org.jetbrains.teamcity.oidc.oidc.OidcUserInfo;

import jetbrains.buildServer.RootUrlHolder;
import jetbrains.buildServer.controllers.interceptors.auth.HttpAuthenticationResult;
import jetbrains.buildServer.controllers.interceptors.auth.HttpAuthenticationSchemeAdapter;
import jetbrains.buildServer.controllers.interceptors.auth.util.HttpAuthUtil;
import jetbrains.buildServer.groups.SUserGroup;
import jetbrains.buildServer.groups.UserGroupManager;
import jetbrains.buildServer.log.LogUtil;
import jetbrains.buildServer.log.Loggers;
import jetbrains.buildServer.serverSide.TeamCityProperties;
import jetbrains.buildServer.serverSide.auth.LoginConfiguration;
import jetbrains.buildServer.serverSide.auth.ServerPrincipal;
import jetbrains.buildServer.users.SUser;
import jetbrains.buildServer.users.UserModelEx;
import jetbrains.buildServer.users.impl.NewUserAccount;
import jetbrains.buildServer.users.impl.UserEx;

public class OidcAuthenticationScheme extends HttpAuthenticationSchemeAdapter {

    private final OidcPluginSettingsStorage settingsStorage;
    private final OidcClient oidcClient;
    private final OidcIdTokenValidator tokenValidator;
    private final OidcStateManager stateManager;
    private final UserModelEx userModel;
    private final UserGroupManager userGroupManager;
    private final RootUrlHolder rootUrlHolder;

    public OidcAuthenticationScheme(
            @NotNull LoginConfiguration loginConfiguration,
            @NotNull OidcPluginSettingsStorage settingsStorage,
            @NotNull OidcClient oidcClient,
            @NotNull OidcIdTokenValidator tokenValidator,
            @NotNull OidcStateManager stateManager,
            @NotNull UserModelEx userModel,
            @NotNull UserGroupManager userGroupManager,
            @NotNull RootUrlHolder rootUrlHolder) {
        this.settingsStorage = settingsStorage;
        this.oidcClient = oidcClient;
        this.tokenValidator = tokenValidator;
        this.stateManager = stateManager;
        this.userModel = userModel;
        this.userGroupManager = userGroupManager;
        this.rootUrlHolder = rootUrlHolder;

        loginConfiguration.registerAuthModuleType(this);
    }

    @NotNull
    @Override
    protected String doGetName() {
        return OidcConstants.AUTH_SCHEME_NAME;
    }

    @NotNull
    @Override
    public String getDescription() {
        return OidcConstants.AUTH_SCHEME_DESCRIPTION;
    }

    @Override
    public boolean isMultipleInstancesAllowed() {
        return false;
    }

    @Override
    public String getEditPropertiesJspFilePath() {
        return OidcConstants.ADMIN_SETTINGS_PATH;
    }

    public boolean isConfigured() {
        OidcPluginSettings s = settingsStorage.getSettings();
        return s.settingsAreConfigured();
    }

    @NotNull
    @Override
    public String describeProperties(@NotNull Map<String, String> properties) {
        String issuerUrl = settingsStorage.getSettings().getIssuerUrl();
        return "Issuer URL: " + (issuerUrl == null ? "<not configured>" : issuerUrl);
    }

    /**
     * Called by TC's auth interceptor for requests that require authentication.
     * Returns {@code notApplicable()} for all requests that are not the OIDC callback
     * carrying a {@code code} parameter.
     */
    @NotNull
    @Override
    public HttpAuthenticationResult processAuthenticationRequest(
            @NotNull HttpServletRequest request,
            @NotNull HttpServletResponse response,
            @NotNull Map<String, String> properties) throws IOException {

        String code = request.getParameter("code");
        if (code == null || !request.getRequestURI().contains(OidcConstants.CALLBACK_PATH)) {
            return HttpAuthenticationResult.notApplicable();
        }

        Loggers.AUTH.debug("OIDC: processing callback for " + request.getRequestURI());

        try {
            return doProcessCallback(request, code);
        } catch (OidcAuthException e) {
            return fail(request, response, e.getMessage());
        } catch (OidcClientException e) {
            Loggers.AUTH.error("OIDC: IdP communication failure during callback", e);
            return fail(request, response, "Authentication failed: could not communicate with identity provider");
        } catch (Exception e) {
            Loggers.AUTH.error("OIDC: unexpected error during callback processing", e);
            return fail(request, response, "Authentication failed: " + e.getMessage());
        }
    }

    // ---- Core callback logic -----------------------------------------------

    @NotNull
    private HttpAuthenticationResult doProcessCallback(
            @NotNull HttpServletRequest request,
            @NotNull String code) throws OidcAuthException, OidcClientException {

        OidcPluginSettings settings = settingsStorage.getSettings();

        // 1. Validate state (anti-CSRF)
        HttpSession session = request.getSession(false);
        if (session == null) {
            throw new OidcAuthException("No session found — state cannot be validated");
        }
        String stateParam = request.getParameter("state");
        if (!stateManager.validateAndConsumeState(session, stateParam)) {
            throw new OidcAuthException("State parameter mismatch — possible CSRF attack");
        }

        // 2. Resolve token endpoint
        String tokenEndpoint = resolveTokenEndpoint(settings);

        // 3. Build redirect URI (must match what was sent to IdP)
        String redirectUri = getCallbackUrl(settings);

        // 4. Exchange code for tokens
        OidcTokenResponse tokenResponse = oidcClient.exchangeCodeForTokens(
                tokenEndpoint, code, redirectUri, settings.getClientId(), settings.getClientSecret());

        String rawIdToken = tokenResponse.getIdToken();
        if (rawIdToken == null || rawIdToken.isEmpty()) {
            throw new OidcAuthException("Token endpoint response did not include an id_token");
        }

        // 5. Validate ID token
        String jwksUri = resolveJwksUri(settings);
        String nonce = stateManager.consumeNonce(session);
        OidcDiscoveryDocument discovery = oidcClient.fetchDiscoveryDocument(settings.getIssuerUrl());
        String expectedIssuer = (discovery != null && discovery.getIssuer() != null)
                ? discovery.getIssuer() : settings.getIssuerUrl();
        OidcIdTokenClaims idTokenClaims = tokenValidator.validateAndDecode(
                rawIdToken, jwksUri, expectedIssuer,
                settings.getClientId(), nonce, settings.getTokenClockSkewSeconds());

        // 6. Optionally fetch userinfo for supplemental claims
        OidcUserInfo userInfo = null;
        String userInfoEndpoint = resolveUserInfoEndpoint(settings);
        if (userInfoEndpoint != null && tokenResponse.getAccessToken() != null) {
            try {
                userInfo = oidcClient.fetchUserInfo(userInfoEndpoint, tokenResponse.getAccessToken());
            } catch (OidcClientException e) {
                Loggers.AUTH.warn("OIDC: failed to fetch userinfo (continuing without it): " + e.getMessage());
            }
        }

        // 7. Resolve TeamCity username
        String username = resolveUsername(settings, idTokenClaims, userInfo);
        if (username == null || username.isEmpty()) {
            throw new OidcAuthException("Could not resolve a username from token claims");
        }

        // 8. Apply email domain allowlist
        String email = resolveClaim(settings.getEmailClaim(), idTokenClaims, userInfo);
        if (!settings.getAllowedEmailDomains().isEmpty()) {
            if (email == null) {
                throw new OidcAuthException("Email claim is required when an email allowlist is configured");
            }
            checkEmailDomain(email, settings.getAllowedEmailDomains());
        }

        String sub = idTokenClaims.getSub();

        // 9. Lookup or create user
        SUser user = userModel.findUserAccount(null, username);
        if (user != null) {
            String existingSub = ((UserEx) user).getAttribute(OidcConstants.OIDC_SUB_ATTRIBUTE);
            if (!sub.equals(existingSub) && TeamCityProperties.getBooleanOrTrue("teamcity.oidc.auth.emptySubAttr.applyEmailCheck")) {
                // we found some user account by username, but they either never logged in with OIDC auth or the sub claim has been changed
                // instead of simply allowing them to login we need to ensure that we can match the user by the verified email
                if (email == null) {
                    Loggers.AUTH.warn("OIDC: the user account is found by '" + username + "' but it was not created by the OIDC auth and there is no email claim available to match it by the verified email");
                    throw new OidcAuthException("Cannot authenticate user with username '" + username + "' (ask system administrator for details)");
                }

                if (!Boolean.TRUE.equals(idTokenClaims.getEmailVerified())) {
                    Loggers.AUTH.warn("OIDC: the user account is found by '" + username + "' but it was not created by the OIDC auth and there is no verified email claim available");
                    throw new OidcAuthException("Cannot authenticate user with username '" + username + "' (ask system administrator for details)");
                }

                String verifiedEmail = ((UserEx) user).getVerifiedEmail();
                if (verifiedEmail == null) {
                    Loggers.AUTH.warn("OIDC: the user account is found by '" + username + "' but it does not have a verified email");
                    throw new OidcAuthException("Cannot authenticate user with username '" + username + "' (ask system administrator for details)");
                }

                if (!email.equals(verifiedEmail)) {
                    Loggers.AUTH.warn("OIDC: the user account is found by '" + username + "' but its verified email '" + verifiedEmail + "' differs from the email claim: '" + email + "'");
                    throw new OidcAuthException("Cannot authenticate user with username '" + username + "' (ask system administrator for details)");
                }
            }
        }

        if (user == null && settings.isCreateUsersAutomatically()) {
            Loggers.AUTH.warn("OIDC: creating a new user account with username '" + username + "'");
            String displayName = resolveClaim(settings.getDisplayNameClaim(), idTokenClaims, userInfo);
            user = userModel.createUserAccount(new NewUserAccount(username, displayName, email, null, Collections.emptyMap()));
            if (email != null && Boolean.TRUE.equals(idTokenClaims.getEmailVerified())) {
                ((UserEx)user).setEmailIsVerified(email);
            }
        }
        if (user == null) {
            throw new OidcAuthException("User '" + username + "' not found and automatic creation of users is disabled");
        }

        // 10. Group sync
        if (settings.isAssignGroups()) {
            List<String> groups = resolveGroups(settings, idTokenClaims, userInfo);
            syncGroups(user, groups, settings.isRemoveUnassignedGroups());
        }

        ((UserEx) user).setAttribute(OidcConstants.OIDC_SUB_ATTRIBUTE, sub);

        // Store access token and user ID in session to support per-request token introspection
        // (OidcTokenIntrospectionInterceptor). Only stored when an access token was issued.
        if (tokenResponse.getAccessToken() != null) {
            session.setAttribute(OidcConstants.SESSION_ACCESS_TOKEN, tokenResponse.getAccessToken());
            session.setAttribute(OidcConstants.SESSION_USER_ID, user.getId());
        }

        Loggers.AUTH.info("OIDC: authenticated user " + LogUtil.describe(user) + " using the claims: (sub='" + sub + "', email='" + email + "')");
        String redirectUrl = getPostLoginRedirect(session, request);
        return HttpAuthenticationResult.authenticated(
                new ServerPrincipal(user.getRealm(), user.getUsername(), null,
                        settings.isCreateUsersAutomatically(), new HashMap<>()),
                true).withRedirect(redirectUrl);
    }

    // ---- Helpers -----------------------------------------------------------

    @NotNull
    private String resolveTokenEndpoint(@NotNull OidcPluginSettings settings) throws OidcClientException {
        if (!settings.isDiscoveryEnabled() && settings.getTokenEndpoint() != null) {
            return settings.getTokenEndpoint();
        }
        return oidcClient.fetchDiscoveryDocument(settings.getIssuerUrl()).getTokenEndpoint();
    }

    @NotNull
    private String resolveJwksUri(@NotNull OidcPluginSettings settings) throws OidcClientException {
        if (!settings.isDiscoveryEnabled() && settings.getJwksUri() != null) {
            return settings.getJwksUri();
        }
        return oidcClient.fetchDiscoveryDocument(settings.getIssuerUrl()).getJwksUri();
    }

    @Nullable
    private String resolveUserInfoEndpoint(@NotNull OidcPluginSettings settings) throws OidcClientException {
        if (!settings.isDiscoveryEnabled()) {
            return settings.getUserInfoEndpoint();
        }
        return oidcClient.fetchDiscoveryDocument(settings.getIssuerUrl()).getUserInfoEndpoint();
    }

    @NotNull
    public String getCallbackUrl(@NotNull OidcPluginSettings settings) {
        String base = rootUrlHolder.getRootUrl();

        // Strip trailing slash to avoid double-slash
        if (base.endsWith("/")) base = base.substring(0, base.length() - 1);
        return base + OidcConstants.CALLBACK_PATH;
    }

    @Nullable
    private String resolveUsername(@NotNull OidcPluginSettings settings,
                                   @NotNull OidcIdTokenClaims claims,
                                   @Nullable OidcUserInfo userInfo) {
        return resolveClaim(settings.getUsernameClaim(), claims, userInfo);
    }

    @Nullable
    private String resolveClaim(@NotNull OidcClaimMappingSettings mapping,
                                @NotNull OidcIdTokenClaims claims,
                                @Nullable OidcUserInfo userInfo) {
        switch (mapping.getMappingType()) {
            case SUB:
                return claims.getSub();
            case CLAIM:
                String claimName = mapping.getClaimName();
                if (claimName == null || claimName.isEmpty()) return null;
                // Try ID token first
                Object value = claims.getRaw().get(claimName);
                if (value != null) return value.toString();
                // Fall back to userinfo
                if (userInfo != null) {
                    Object uiValue = userInfo.getRaw().get(claimName);
                    if (uiValue != null) return uiValue.toString();
                }
                return null;
            case NONE:
            default:
                return null;
        }
    }

    private void checkEmailDomain(@NotNull String email, @NotNull List<String> allowedDomains) throws OidcAuthException {
        int atIdx = email.lastIndexOf('@');
        if (atIdx < 0) throw new OidcAuthException("Email '" + email + "' is not valid");
        String domain = email.substring(atIdx + 1).toLowerCase(Locale.ROOT);
        boolean allowed = allowedDomains.stream()
                .anyMatch(d -> d.toLowerCase(Locale.ROOT).equals(domain));
        if (!allowed) {
            throw new OidcAuthException("Email domain '" + domain + "' is not in the allowed domains list");
        }
    }

    @NotNull
    private List<String> resolveGroups(@NotNull OidcPluginSettings settings,
                                       @NotNull OidcIdTokenClaims claims,
                                       @Nullable OidcUserInfo userInfo) {
        String claimName = settings.getGroupsClaimName();
        Object raw = claims.getRaw().get(claimName);
        if (raw == null && userInfo != null) raw = userInfo.getRaw().get(claimName);
        if (raw == null) return Collections.emptyList();

        if (raw instanceof List) {
            @SuppressWarnings("unchecked")
            List<Object> list = (List<Object>) raw;
            return list.stream().filter(Objects::nonNull).map(Object::toString).map(this::extractGroupName).collect(Collectors.toList());
        }
        // Handle space- or comma-separated string
        String str = raw.toString().trim();
        if (str.isEmpty()) return Collections.emptyList();
        return Arrays.stream(str.split("[,\\s]+"))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .map(this::extractGroupName)
                .collect(Collectors.toList());
    }

    /**
     * Extracts the leaf name from a group path.
     * Keycloak includes groups as full paths (e.g. {@code /org/subteam/test_group});
     * we only match against the last segment so TC group keys don't need to encode the full path.
     */
    @NotNull
    private String extractGroupName(@NotNull String groupPath) {
        int slash = groupPath.lastIndexOf('/');
        return slash >= 0 ? groupPath.substring(slash + 1) : groupPath;
    }

    private void syncGroups(@NotNull SUser user, @NotNull List<String> idpGroups, boolean removeUnassigned) {
        Map<String, SUserGroup> tcGroups = new HashMap<>();
        for (SUserGroup g : userGroupManager.getUserGroups()) {
            tcGroups.put(g.getKey().toLowerCase(Locale.ROOT), g);
        }

        Set<String> currentGroupKeys = user.getUserGroups().stream()
                .filter(g -> !"ALL_USERS_GROUP".equals(g.getKey()))
                .map(g -> g.getKey().toLowerCase(Locale.ROOT))
                .collect(Collectors.toSet());

        Set<String> idpGroupKeys = idpGroups.stream()
                .map(s -> s.toLowerCase(Locale.ROOT))
                .collect(Collectors.toSet());

        // Add groups present in IdP claim but not yet assigned in TC
        for (String key : idpGroupKeys) {
            if (!currentGroupKeys.contains(key)) {
                SUserGroup group = tcGroups.get(key);
                if (group != null) {
                    Loggers.AUTH.info("OIDC: adding user '" + user.getUsername() + "' to group '" + key + "'");
                    group.addUser(user);
                } else {
                    Loggers.AUTH.debug("OIDC: no TC group found for IdP group key '" + key + "'");
                }
            }
        }

        // Optionally remove groups absent from IdP claim
        if (removeUnassigned) {
            for (String key : currentGroupKeys) {
                if (!idpGroupKeys.contains(key)) {
                    SUserGroup group = tcGroups.get(key);
                    if (group != null) {
                        Loggers.AUTH.info("OIDC: removing user '" + user.getUsername() + "' from group '" + key + "'");
                        group.removeUser(user);
                    }
                }
            }
        }
    }

    @NotNull
    private String getPostLoginRedirect(@NotNull HttpSession session, @NotNull HttpServletRequest request) {
        Object stored = session.getAttribute(OidcConstants.SESSION_REDIRECT_URL);
        if (stored instanceof String && !((String) stored).isEmpty()) {
            session.removeAttribute(OidcConstants.SESSION_REDIRECT_URL);
            return (String) stored;
        }
        Object urlKey = session.getAttribute("URL_KEY");
        if (urlKey instanceof String && !((String) urlKey).isEmpty()) {
            session.removeAttribute("URL_KEY");
            return (String) urlKey;
        }
        return request.getContextPath() + "/";
    }

    @NotNull
    private HttpAuthenticationResult fail(@NotNull HttpServletRequest request,
                                          @NotNull HttpServletResponse response,
                                          @NotNull String reason) throws IOException {
        Loggers.AUTH.warn("OIDC: authentication failed — " + reason);
        HttpAuthUtil.setUnauthenticatedReason(request, reason);
        String loginPage = request.getContextPath() + "/login.html?authError="
                + URLEncoder.encode(reason, "UTF-8");
        response.sendRedirect(loginPage);
        return HttpAuthenticationResult.unauthenticated();
    }
}
