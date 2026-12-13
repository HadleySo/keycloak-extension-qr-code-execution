package com.hadleyso.keycloak.qrauth.forms;

import org.keycloak.WebAuthnConstants;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.authenticators.browser.UsernamePasswordForm;
import org.keycloak.authentication.authenticators.browser.WebAuthnConditionalUIAuthenticator;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.forms.login.freemarker.model.LoginBean;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.sessions.AuthenticationSessionModel;

import com.hadleyso.keycloak.qrauth.QrUtils;
import com.hadleyso.keycloak.qrauth.resources.QrAuthenticatorResourceProvider;
import com.hadleyso.keycloak.qrauth.resources.QrAuthenticatorResourceProviderFactory;

import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriBuilder;
import lombok.extern.jbosslog.JBossLog;
import org.jboss.logging.Logger;

@JBossLog
public class QrUsernamePasswordForm extends UsernamePasswordForm {
    private static final Logger logger = Logger.getLogger(QrUsernamePasswordForm.class);

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        log.info("QrUsernamePasswordForm.authenticate");

        AuthenticatorConfigModel config = context.getAuthenticatorConfig();

        final AuthenticationSessionModel authSession = context.getAuthenticationSession();
        final KeycloakSession session = context.getSession();
        RealmModel realm = context.getRealm();

        // Rejected then cancel
        String reject = authSession.getAuthNote(QrUtils.REJECT);
        if (reject == QrUtils.REJECT) {
            if (logger.isTraceEnabled()) {
                logger.tracef("Flow '%s' was rejected by remote by user", context.toString());
            }
            QrUtils.rejectedBruteForce(context);
            context.clearUser();
            context.failure(AuthenticationFlowError.ACCESS_DENIED);
            return;
        }

        // Timeout
        if (QrUtils.timeoutPassed(context)) {
            if (logger.isTraceEnabled()) {
                logger.tracef("Flow '%s' has expired", context.toString());
            }
            context.failure(AuthenticationFlowError.EXPIRED_CODE);
            return;
        }

        // Check if authenticated
        UserModel user = null;
        String authOkUserId = authSession.getAuthNote(QrUtils.AUTHENTICATED_USER_ID);
        if (authOkUserId != null) {
            user = session.users().getUserById(realm, authOkUserId);
        }
        if (user != null) {
            // Attach the user to the flow
            if (logger.isTraceEnabled()) {
                logger.tracef("Attaching user '%s' '%s' to flow '%s'", user.getId(), user.getUsername(), context.toString());
            }
            context.setUser(user);
            QrUtils.handleACR(config, context);
            QrUtils.handleCredTransfer(config, context);
            context.success();
            return;
        }

        // NOT LOGGED IN BY QR

        if (context.getUser() != null) {
            if (alreadyAuthenticatedUsingPasswordlessCredential(context)) {
                // if already authenticated using passwordless webauthn just success
                context.success();
                return;
            }
        }

        // https://github.com/keycloak/keycloak/blob/39c4c1ed942a4bdcc0a3c4d68a9b853a082ea9a2/services/src/main/java/org/keycloak/authentication/authenticators/browser/UsernamePasswordForm.java#L127-L133

        MultivaluedMap<String, String> formData = new MultivaluedHashMap<>();


        // setup webauthn data when passkeys enabled
        if (isConditionalPasskeysEnabled(context.getUser())) {
            webauthnAuth.fillContextForm(context);
        }


        // Response challengeResponse = challenge(context, formData);
        Response challengeResponse = setFormData(context, formData);
        if (challengeResponse == null) {
            return;
        }
        context.challenge(challengeResponse);
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        log.info("QrUsernamePasswordForm.action");

        // Handle passkey authentication
        WebAuthnConditionalUIAuthenticator webauthn =
            new WebAuthnConditionalUIAuthenticator(
                context.getSession(),
                ctx -> ctx.form()
                    .setAttribute("login", new LoginBean(null))
                    .createForm("qr-login.ftl")
            );

        var formData = context.getHttpRequest().getDecodedFormParameters();
        if (webauthn.isPasskeysEnabled()) {
            log.info("QrUsernamePasswordForm.action isPasskeysEnabled");
            
            if (formData.containsKey(WebAuthnConstants.ERROR) && formData.getFirst(WebAuthnConstants.ERROR).length() > 0) {
                Response challengeResponse = setFormData(context, formData);
                context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS, challengeResponse);                
                return;
            }

            if (formData.containsKey(WebAuthnConstants.AUTHENTICATOR_DATA)) {
                webauthn.action(context);
                return;
            }

        }

        super.action(context);
    }

    protected Response setFormData(AuthenticationFlowContext context, MultivaluedMap<String, String> formData) {
        log.info("QrUsernamePasswordForm.setFormData");

        final AuthenticationSessionModel authSession = context.getAuthenticationSession();
        AuthenticatorConfigModel config = context.getAuthenticatorConfig();
        final KeycloakSession session = context.getSession();


        // Check if already made
        String link = authSession.getAuthNote(QrUtils.NOTE_QR_LINK);
        String shortCode = authSession.getAuthNote(QrUtils.NOTE_SHORT_CODE);

        // Get short code enable
        Boolean shortEnable = false;
        if (config != null) {
            shortEnable = Boolean.valueOf(config.getConfig().get("short.enable"));
        }

        if (link == null) {
            // Create token and convert to link
            String token = QrUtils.createPublicToken(context, QrUtils.transferAcrEnabled(config));
            if (token == null) {
                context.failure(AuthenticationFlowError.INTERNAL_ERROR);
                return null;
            }
            link = QrUtils.linkFromActionToken(context.getSession(), context.getRealm(), token, true);
            authSession.setAuthNote(QrUtils.NOTE_QR_LINK, link);
            if (shortEnable) {
                shortCode = QrUtils.createShortCode(session, token);
                authSession.setAuthNote(QrUtils.NOTE_SHORT_CODE, shortCode);
            }
            if (logger.isTraceEnabled()) {
                logger.tracef("Created new token with link - token: '%s;", token);
            }
        }
        if (shortCode == null){
            shortCode = "";
        }

        String qrImageData = QrUtils.qrCode(link);

        // Get execution ID for auto-refresh form
        // and TabID
        String execId = context.getExecution().getId();
        String tabId = authSession.getTabId();


        if (logger.isTraceEnabled()) {
            logger.tracef("Serving session '%s' with tabId '%s' with token in link: '%s;", execId, tabId, link);
        }

        // Get alignment
        String alignment = "Center";
        if (config != null) {
            alignment = config.getConfig().get("display.alignment");
            if (alignment == null)
                alignment = "Center";
        }

        // Create short code endpoint
        UriBuilder uriBuilder = UriBuilder.fromUri(session.getContext().getUri().getBaseUri())
                .path("realms")
                .path(session.getContext().getRealm().getName())
                .path(QrAuthenticatorResourceProviderFactory.getStaticId())
                .path(QrAuthenticatorResourceProvider.class, "userShortCodeStart");

        String shortCodeLink = uriBuilder.build().toString();

        formData.add("QRauthExecId", execId);
        formData.add("QRauthToken", link);
        formData.add("tabId", tabId);
        formData.add("alignment", alignment);
        formData.add("ShortCode", shortCode);
        formData.add("QRauthImage", qrImageData);
        formData.add("ShortCodeLink", shortCodeLink);

        String loginHint = context.getAuthenticationSession().getClientNote(OIDCLoginProtocol.LOGIN_HINT_PARAM);

        String rememberMeUsername = AuthenticationManager.getRememberMeUsername(context.getSession());

        LoginFormsProvider form = context.form();
        if (context.getUser() != null) {
            form.setAttribute(LoginFormsProvider.USERNAME_HIDDEN, true);
            form.setAttribute(LoginFormsProvider.REGISTRATION_DISABLED, true);
            context.getAuthenticationSession().setAuthNote(USER_SET_BEFORE_USERNAME_PASSWORD_AUTH, "true");
        } else {
            context.getAuthenticationSession().removeAuthNote(USER_SET_BEFORE_USERNAME_PASSWORD_AUTH);
            if (loginHint != null || rememberMeUsername != null) {
                if (loginHint != null) {
                    formData.add(AuthenticationManager.FORM_USERNAME, loginHint);
                } else {
                    formData.add(AuthenticationManager.FORM_USERNAME, rememberMeUsername);
                    formData.add("rememberMe", "on");
                }
            }
        }

        WebAuthnConditionalUIAuthenticator webauthn =
            new WebAuthnConditionalUIAuthenticator(
                context.getSession(),
                ctx -> ctx.form()
                    .setAttribute("login", new LoginBean(null))
                    .createForm("qr-login.ftl")
            );


        if (!formData.isEmpty()) {
            form.setAttribute("login", new LoginBean(formData));

            for (String key : formData.keySet()) {
                form.setAttribute(key, formData.getFirst(key));
            }

            form.setFormData(formData);

        } else {
            log.info("QrUsernamePasswordForm.setFormData formData.isEmpty");

            form.setAttribute("login", new LoginBean(new MultivaluedHashMap<>()));
        }

        if (webauthn.isPasskeysEnabled()) {
            webauthn.fillContextForm(context);
        }

        return form.createForm("qr-login.ftl");
    }
}
