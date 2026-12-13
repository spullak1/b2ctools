const B2C_CONFIG = {
    tenant: "{{TENANT}}",
    domain: "{{DOMAIN}}",

    testEmails: "{{TEST_EMAILS}}",

    clientId: "{{CLIENT_ID}}",

    policies: {
        SecondAndRegularLogin: "{{SIGNIN_POLICY}}",
        PasswordChange: "{{PASSWORD_CHANGE_POLICY}}"
    },

    invite: {
        route: "/invite",
        policy: "{{INVITE_POLICY}}"
    },

    redirectUri: "http://localhost:{{WEB_PORT}}/",
    postLogoutUri: "http://localhost:{{WEB_PORT}}/",

    scopes: [
        "openid",
        "profile",
        "email",
        "{{BFF_PERMISSION}}",
    ],

    bffBaseUrl: "http://localhost:{{BFF_PORT}}",

    cacheLocation: "localStorage",
    storeAuthStateInCookie: false,
    logEndpoint: "/api/log"
};