const B2C_CONFIG = {
    tenant: "efmnonprod",
    domain: "efmnonprod.onmicrosoft.com",

    testEmails: ["jane.doe.asdas@team688996.testinator.email","calvin_phone@team688996.testinator.email","calvin_nophone@team688996.testinator.email","efmdigimodoidctest@dev.ehi.com"],

    clientId: "3c9fd16d-917b-471c-a574-4a2b5f224cfe",

    policies: {
        SecondAndRegularLogin: "B2C_1A_SIGNINADAPTIVE_Test",
        PasswordChange: "B2C_1A_PasswordChange"
    },

    invite: {
        route: "/invite",
        policy: "B2C_1A_InvitePasswordSet_Test"
    },

    redirectUri: "http://localhost:3085/",
    postLogoutUri: "http://localhost:3085/",

    scopes: [
        "openid",
        "profile",
        "email",
        "https://efmnonprod.onmicrosoft.com/testwebapi/profile.read",
    ],

    bffBaseUrl: "http://localhost:8000",

    cacheLocation: "localStorage",
    storeAuthStateInCookie: false,
    logEndpoint: "/api/log"
};
