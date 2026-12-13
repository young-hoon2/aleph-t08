"use strict";

const form = document.getElementById("register-form");
const button = document.getElementById("register-button");
const message = document.getElementById("register-message");

let busy = false;

const errorMessages = {
    INVALID_INPUT: "사용자 ID와 패스키 이름을 확인해 주세요.",
    ACCOUNT_UNAVAILABLE: "사용할 수 없는 사용자 ID입니다.",
    CHALLENGE_UNAVAILABLE: "등록 요청이 만료되었거나 이미 사용되었습니다.",
    INVALID_CREDENTIAL: "올바르지 않은 자격 증명입니다.",
    USER_VERIFICATION_REQUIRED: "인증기의 사용자 검증이 필요합니다.",
    REGISTRATION_VERIFICATION_FAILED: "패스키 검증에 실패했습니다.",
    ACCESS_DENIED: "요청이 거절되었습니다. 페이지를 새로고침해 주세요.",
    ALREADY_AUTHENTICATED: "이미 인증된 상태입니다."
};

function showMessage(text, state = "info") {
    message.textContent = text;
    message.dataset.state = state;
}

function base64url(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = "";

    for (const byte of bytes) {
        binary += String.fromCharCode(byte);
    }

    return btoa(binary)
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/, "");
}

function serializeRegistration(credential) {
    return {
        id: credential.id,
        rawId: base64url(credential.rawId),
        type: credential.type,
        response: {
            clientDataJSON:
                base64url(credential.response.clientDataJSON),
            attestationObject:
                base64url(credential.response.attestationObject),
            transports:
                typeof credential.response.getTransports === "function"
                    ? credential.response.getTransports()
                    : []
        },
        clientExtensionResults:
            credential.getClientExtensionResults()
    };
}

async function request(path, body, csrf) {
    const headers = {
        "Accept": "application/json"
    };

    const options = {
        method: body === undefined ? "GET" : "POST",
        credentials: "same-origin",
        cache: "no-store",
        headers
    };

    if (body !== undefined) {
        headers["Content-Type"] = "application/json";
        headers[csrf.headerName] = csrf.token;
        options.body = JSON.stringify(body);
    }

    const response = await fetch(path, options);

    const data = await response.json().catch(() => null);

    if (!response.ok || data === null) {
        const error = new Error(
            data?.error || "REQUEST_FAILED"
        );

        error.status = response.status;
        throw error;
    }

    return data;
}

form.addEventListener("submit", async event => {
    event.preventDefault();

    if (busy) {
        return;
    }

    if (!window.isSecureContext
            || !window.PublicKeyCredential
            || !navigator.credentials
            || typeof PublicKeyCredential
                .parseCreationOptionsFromJSON !== "function") {

        showMessage(
            "WebAuthn을 지원하는 최신 브라우저와 보안 연결이 필요합니다.",
            "error"
        );

        return;
    }

    setBusy(true);

    let csrf = null;
    let registrationStarted = false;
    let finishAttempted = false;

    try {
        showMessage("등록 요청을 준비하고 있습니다.");

        csrf = await request("/api/auth/csrf");

        const username =
            document.getElementById("username").value.trim();

        const nickname =
            document.getElementById("nickname").value.trim();

        const options = await request(
            "/api/auth/register/start",
            { username, nickname },
            csrf
        );

        registrationStarted = true;

        const publicKey =
            PublicKeyCredential.parseCreationOptionsFromJSON(
                options.publicKey
            );

        showMessage("인증기에서 패스키 등록을 완료해 주세요.");

        const credential =
            await navigator.credentials.create({ publicKey });

        if (!credential) {
            throw new Error("REGISTRATION_CANCELLED");
        }

        const credentialJson = JSON.stringify(
            serializeRegistration(credential)
        );

        showMessage("서버에서 등록 응답을 검증하고 있습니다.");

        finishAttempted = true;

        const result = await request(
            "/api/auth/register/finish",
            { credentialJson },
            csrf
        );

        registrationStarted = false;

        if (result.status !== "REGISTERED") {
            throw new Error("UNEXPECTED_RESPONSE");
        }

        showMessage(
            "패스키 등록에 성공했습니다. 사용자 ID: "
                + result.username
                + " / 위 로그인 양식에서 패스키로 인증해 주세요.",
            "success"
        );

        loginUsername.value = result.username;
        form.reset();

    } catch (error) {

        let cancelConfirmed = false;

        if (registrationStarted && !finishAttempted && csrf) {
            try {
                await request(
                    "/api/auth/register/cancel",
                    {},
                    csrf
                );

                cancelConfirmed = true;

            } catch {
                cancelConfirmed = false;
            }
        }

        if (error.name === "NotAllowedError"
                || error.name === "AbortError"
                || error.message === "REGISTRATION_CANCELLED") {

            showMessage(
                cancelConfirmed
                    ? "패스키 등록이 취소되었거나 만료되었습니다. 서버의 등록 요청을 폐기했습니다."
                    : "패스키 등록이 중단되었습니다. 서버 등록 요청의 폐기 여부는 확인되지 않았습니다.",
                "error"
            );

        } else if (
            Object.prototype.hasOwnProperty.call(
                errorMessages,
                error.message
            )
        ) {
            showMessage(
                errorMessages[error.message],
                "error"
            );

        } else if (finishAttempted) {
            showMessage(
                "등록 결과를 확인하지 못했습니다. 다시 등록하기 전에 서버 상태를 확인해 주세요.",
                "error"
            );

        } else {
            showMessage(
                "등록 요청에 실패했습니다. 브라우저 및 연결 상태를 확인해 주세요.",
                "error"
            );
        }

    } finally {
        setBusy(false);
    }
});

/* T08 passkey authentication */

const loginForm = document.getElementById("login-form");
const loginUsername = document.getElementById("login-username");
const loginButton = document.getElementById("login-button");
const loginMessage = document.getElementById("login-message");

const loginSection = document.getElementById("login-section");
const registerSection = document.getElementById("register-section");
const privateSection = document.getElementById("private-section");

const authStatus = document.getElementById("auth-status");
const currentUser = document.getElementById("current-user");
const privateItems = document.getElementById("private-items");

const logoutButton = document.getElementById("logout-button");
const checkButton = document.getElementById("check-session-button");

function setBusy(value) {
    busy = value;

    for (const control of [
        button,
        loginButton,
        logoutButton,
        checkButton
    ]) {
        control.disabled = value;
    }

    passkeyAddButton.disabled = value;
    passkeyNickname.disabled = value;

    for (const control of
            passkeyList.querySelectorAll("button")) {

        control.disabled =
            value || control.dataset.last === "true";
    }
}

function setStatus(element, text, state = "info") {
    element.textContent = text;
    element.dataset.state = state;
}

function showLoginMessage(text, state = "info") {
    setStatus(loginMessage, text, state);
}

function lockWorkspace(
        text = "잠김 - 패스키 인증 필요",
        state = "info") {

    privateSection.hidden = true;
    privateItems.replaceChildren();

    passkeySection.hidden = true;
    passkeyList.replaceChildren();
    passkeyCount.textContent = "";
    passkeyAddForm.reset();
    activeUsername = null;

    setStatus(
        passkeyMessage,
        "패스키 관리 기능을 사용할 수 있습니다."
    );
    currentUser.textContent = "";

    loginSection.hidden = false;
    registerSection.hidden = false;

    // T08 reset stale auth messages
    showLoginMessage(
        "등록한 사용자 ID를 입력해 주세요."
    );

    showMessage(
        "등록할 준비가 되었습니다."
    );

    setStatus(authStatus, text, state);
}

function serializeAssertion(credential) {
    const response = credential.response;

    const result = {
        id: credential.id,
        rawId: base64url(credential.rawId),
        type: credential.type,
        response: {
            clientDataJSON:
                base64url(response.clientDataJSON),
            authenticatorData:
                base64url(response.authenticatorData),
            signature:
                base64url(response.signature)
        },
        clientExtensionResults:
            credential.getClientExtensionResults()
    };

    if (response.userHandle !== null
            && response.userHandle !== undefined) {

        result.response.userHandle =
            base64url(response.userHandle);
    }

    return result;
}

function renderPrivateItems(items) {
    if (!Array.isArray(items)) {
        throw new Error("UNEXPECTED_RESPONSE");
    }

    const categories = new Map([
        ["PROJECT_MEMO", "프로젝트 메모"],
        ["LEARNING_PLAN", "학습 계획"],
        ["REFLECTION", "회고"]
    ]);

    const fragment = document.createDocumentFragment();

    for (const item of items) {
        if (!item
                || typeof item.title !== "string"
                || typeof item.content !== "string") {

            throw new Error("UNEXPECTED_RESPONSE");
        }

        const article = document.createElement("article");
        article.className = "private-card";

        const category = document.createElement("span");
        category.className = "private-category";
        category.textContent =
            categories.get(item.category) || "비공개 자료";

        const title = document.createElement("h3");
        title.textContent = item.title;

        const content = document.createElement("p");
        content.textContent = item.content;

        article.append(category, title, content);
        fragment.append(article);
    }

    if (items.length === 0) {
        const empty = document.createElement("p");
        empty.textContent = "등록된 자료가 없습니다.";
        fragment.append(empty);
    }

    privateItems.replaceChildren(fragment);
}

async function refreshWorkspace() {
    lockWorkspace("서버에서 인증 상태를 확인하고 있습니다.");

    try {
        const me = await request("/api/auth/me");

        if (me.authenticated !== true
                || typeof me.username !== "string") {

            throw new Error("UNEXPECTED_RESPONSE");
        }

        const items = await request("/api/private/items");
        const passkeys = await request("/api/auth/passkeys");

        renderPrivateItems(items);
        renderPasskeys(passkeys);

        activeUsername = me.username;

        currentUser.textContent =
            "인증된 사용자: " + me.username;

        loginSection.hidden = true;
        registerSection.hidden = true;
        privateSection.hidden = false;
        passkeySection.hidden = false;

        setStatus(
            authStatus,
            "인증 완료 - 본인의 자료만 열람할 수 있습니다.",
            "success"
        );

        return true;

    } catch (error) {
        if (error.status === 401) {

            lockWorkspace(
                error.message === "SESSION_INVALIDATED"
                    ? "세션이 무효화되었습니다. 다시 로그인해 주세요."
                    : "잠김 - 패스키 인증 필요"
            );

        } else {
            lockWorkspace(
                "인증 상태를 확인하지 못했습니다. 자료를 숨긴 상태로 유지합니다.",
                "error"
            );
        }

        return false;
    }
}

async function checkSession() {
    if (busy) {
        return;
    }

    setBusy(true);

    try {
        await refreshWorkspace();
    } finally {
        setBusy(false);
    }
}

loginForm.addEventListener("submit", async event => {
    event.preventDefault();

    if (busy) {
        return;
    }

    if (!window.isSecureContext
            || !window.PublicKeyCredential
            || !navigator.credentials
            || typeof PublicKeyCredential
                .parseRequestOptionsFromJSON !== "function") {

        showLoginMessage(
            "WebAuthn을 지원하는 최신 브라우저가 필요합니다.",
            "error"
        );

        return;
    }

    const username = loginUsername.value.trim();

    setBusy(true);

    let csrf = null;
    let loginStarted = false;
    let finishAttempted = false;

    try {
        showLoginMessage("로그인 요청을 준비하고 있습니다.");

        csrf = await request("/api/auth/csrf");

        const options = await request(
            "/api/auth/login/start",
            { username },
            csrf
        );

        loginStarted = true;

        const publicKey =
            PublicKeyCredential.parseRequestOptionsFromJSON(
                options.publicKey
            );

        showLoginMessage(
            "인증기에서 본인 확인을 완료해 주세요."
        );

        const credential =
            await navigator.credentials.get({ publicKey });

        if (!credential) {
            throw new Error("LOGIN_CANCELLED");
        }

        const credentialJson = JSON.stringify(
            serializeAssertion(credential)
        );

        finishAttempted = true;

        showLoginMessage(
            "서버에서 패스키 서명을 검증하고 있습니다."
        );

        const result = await request(
            "/api/auth/login/finish",
            { credentialJson },
            csrf
        );

        loginStarted = false;

        if (result.status !== "AUTHENTICATED") {
            throw new Error("UNEXPECTED_RESPONSE");
        }

        const confirmed = await refreshWorkspace();

        if (!confirmed) {
            showLoginMessage(
                "인증 후 상태를 확인하지 못했습니다. 인증 상태 확인 버튼을 사용해 주세요.",
                "error"
            );
        } else {
            showLoginMessage("패스키 로그인 성공", "success");
            loginForm.reset();
        }

    } catch (error) {

        let cancelConfirmed = false;

        if (loginStarted && !finishAttempted && csrf) {
            try {
                await request(
                    "/api/auth/login/cancel",
                    {},
                    csrf
                );

                cancelConfirmed = true;

            } catch {
                cancelConfirmed = false;
            }
        }

        if (error.name === "NotAllowedError"
                || error.name === "AbortError"
                || error.message === "LOGIN_CANCELLED") {

            showLoginMessage(
                cancelConfirmed
                    ? "로그인이 취소되었거나 만료되었습니다. 서버 요청을 폐기했습니다."
                    : "로그인이 중단되었습니다. 서버 요청 폐기 여부는 확인되지 않았습니다.",
                "error"
            );

        } else if (
            error.message === "LOGIN_VERIFICATION_FAILED"
        ) {
            showLoginMessage(
                "로그인에 실패했습니다. 사용자 ID와 패스키를 확인해 주세요.",
                "error"
            );

        } else if (
            error.message === "CHALLENGE_UNAVAILABLE"
        ) {
            showLoginMessage(
                "로그인 요청이 만료되었거나 이미 사용되었습니다.",
                "error"
            );

        } else if (finishAttempted) {

            const confirmed = await refreshWorkspace();

            if (!confirmed) {
                showLoginMessage(
                    "로그인 결과를 확인하지 못했습니다. 다시 인증 상태를 확인해 주세요.",
                    "error"
                );
            }

        } else {
            showLoginMessage(
                "로그인 요청에 실패했습니다. 연결 및 인증기 상태를 확인해 주세요.",
                "error"
            );
        }

    } finally {
        setBusy(false);
    }
});

logoutButton.addEventListener("click", async () => {
    if (busy) {
        return;
    }

    setBusy(true);

    lockWorkspace("로그아웃을 처리하고 있습니다.");

    try {
        // Fetch a fresh CSRF token from the authenticated session.
        const csrf = await request("/api/auth/csrf");

        const result = await request(
            "/api/auth/logout",
            {},
            csrf
        );

        if (result.status !== "LOGGED_OUT") {
            throw new Error("UNEXPECTED_RESPONSE");
        }

        lockWorkspace(
            "로그아웃되었습니다. 비공개 자료가 잠겼습니다.",
            "success"
        );

        showLoginMessage(
            "다시 로그인하려면 사용자 ID를 입력해 주세요."
        );

    } catch {
        lockWorkspace(
            "로그아웃 완료 여부를 확인하지 못했습니다. 인증 상태를 다시 확인해 주세요.",
            "error"
        );

    } finally {
        setBusy(false);
    }
});

checkButton.addEventListener("click", checkSession);

// Clear private content before the page enters browser history cache.
window.addEventListener("pagehide", () => {
    lockWorkspace();
});

window.addEventListener("pageshow", event => {
    if (event.persisted) {
        window.location.reload();
    }
});


/* T08 passkey management */

const passkeySection =
    document.getElementById("passkey-section");

const passkeyList =
    document.getElementById("passkey-list");

const passkeyCount =
    document.getElementById("passkey-count");

const passkeyAddForm =
    document.getElementById("passkey-add-form");

const passkeyNickname =
    document.getElementById("passkey-add-nickname");

const passkeyAddButton =
    document.getElementById("passkey-add-button");

const passkeyMessage =
    document.getElementById("passkey-message");

let activeUsername = null;

function showPasskeyMessage(text, state = "info") {
    setStatus(passkeyMessage, text, state);
}

function formatPasskeyDate(value) {
    if (value === null || value === undefined) {
        return "사용 기록 없음";
    }

    const date = new Date(value);

    if (Number.isNaN(date.getTime())) {
        throw new Error("UNEXPECTED_RESPONSE");
    }

    return new Intl.DateTimeFormat("ko-KR", {
        dateStyle: "medium",
        timeStyle: "medium",
        timeZone: "Asia/Seoul"
    }).format(date) + " KST";
}

function renderPasskeys(items) {
    if (!Array.isArray(items)) {
        throw new Error("UNEXPECTED_RESPONSE");
    }

    const fragment = document.createDocumentFragment();

    for (const item of items) {
        if (!item ||
            typeof item.credentialId !== "string" ||
            !item.credentialId ||
            typeof item.nickname !== "string" ||
            typeof item.createdAt !== "string") {

            throw new Error("UNEXPECTED_RESPONSE");
        }

        const card = document.createElement("article");

        card.className = "private-card passkey-card";

        const title = document.createElement("h3");

        title.textContent = item.nickname;

        const details = document.createElement("dl");

        details.className = "passkey-details";

        function addDetail(label, value) {
            const dt = document.createElement("dt");
            const dd = document.createElement("dd");

            dt.textContent = label;
            dd.textContent = value;

            details.append(dt, dd);
        }

        addDetail(
            "등록일",
            formatPasskeyDate(item.createdAt)
        );

        addDetail(
            "마지막 사용",
            formatPasskeyDate(item.lastUsedAt)
        );

        const remove = document.createElement("button");

        remove.type = "button";
        remove.className = "danger-button";

        const last = items.length <= 1;

        remove.dataset.last = String(last);

        remove.disabled = busy || last;

        remove.textContent = last
            ? "삭제 불가 - 마지막 패스키"
            : "패스키 삭제";

        remove.setAttribute(
            "aria-label",
            item.nickname + " " + remove.textContent
        );

        remove.addEventListener("click", () => {
            deleteManagedPasskey(item);
        });

        card.append(title, details, remove);

        fragment.append(card);
    }

    if (items.length === 0) {
        const empty = document.createElement("p");

        empty.textContent = "등록된 패스키가 없습니다.";

        fragment.append(empty);
    }

    passkeyList.replaceChildren(fragment);

    passkeyCount.textContent =
        "등록된 패스키 " + items.length + "개";
}

function managementError(error) {
    if (error.name === "NotAllowedError" ||
        error.name === "AbortError" ||
        error.message === "USER_CANCELLED") {

        return "인증이 취소되었거나 시간이 초과되었습니다.";
    }

    switch (error.message) {
        case "LAST_PASSKEY_REQUIRED":
            return "마지막 패스키는 삭제할 수 없습니다.";

        case "SURVIVING_PASSKEY_REQUIRED":
            return "삭제하지 않을 다른 패스키로 인증해 주세요.";

        case "CHALLENGE_UNAVAILABLE":
            return "인증 요청이 만료되었습니다. 다시 시도해 주세요.";

        case "INVALID_INPUT":
            return "패스키 이름 또는 입력 정보를 확인해 주세요.";

        case "CREDENTIAL_UNAVAILABLE":
            return "이미 등록되었거나 사용할 수 없는 패스키입니다.";

        case "SESSION_INVALIDATED":
        case "AUTHENTICATION_REQUIRED":
            return "인증 세션이 종료되었습니다. 다시 로그인해 주세요.";

        default:
            return "요청을 완료하지 못했습니다. 현재 상태를 확인해 주세요.";
    }
}

function managementSupported() {
    return window.isSecureContext &&
        window.PublicKeyCredential &&
        navigator.credentials &&
        typeof PublicKeyCredential
            .parseRequestOptionsFromJSON === "function" &&
        typeof PublicKeyCredential
            .parseCreationOptionsFromJSON === "function";
}

async function cancelManagement(base, csrf) {
    if (!csrf) {
        return false;
    }

    try {
        const result = await request(
            base + "/cancel",
            {},
            csrf
        );

        return result.status === "CANCELLED";

    } catch {
        return false;
    }
}

async function recoverManagement(
        error, base, csrf, pending, finishAttempted) {

    const cancelled = pending
        ? await cancelManagement(base, csrf)
        : true;

    const authenticated = await refreshWorkspace();

    const detail = finishAttempted
        ? "서버의 현재 등록 상태를 확인한 후 다시 시도해 주세요."
        : cancelled
            ? "새 요청을 시작할 수 있습니다."
            : "이전 요청의 정리 여부는 확인되지 않았습니다.";

    const text = managementError(error) + " " + detail;

    if (authenticated) {
        showPasskeyMessage(text, "error");
    } else {
        showLoginMessage(text, "error");
    }
}

passkeyAddForm.addEventListener("submit", async event => {
    event.preventDefault();

    if (busy || passkeySection.hidden) {
        return;
    }

    if (!managementSupported()) {
        showPasskeyMessage(
            "WebAuthn을 지원하는 최신 브라우저가 필요합니다.",
            "error"
        );

        return;
    }

    const nickname = passkeyNickname.value.trim();

    if (!nickname || nickname.length > 80) {
        showPasskeyMessage(
            "패스키 이름을 확인해 주세요.",
            "error"
        );

        return;
    }

    const base = "/api/auth/passkeys/add";

    let csrf = null;
    let pending = false;
    let finishAttempted = false;

    setBusy(true);

    try {
        csrf = await request("/api/auth/csrf");

        pending = true;

        const reauth = await request(
            base + "/reauth/start",
            { nickname },
            csrf
        );

        showPasskeyMessage(
            "기존 패스키로 본인 확인을 완료해 주세요."
        );

        const assertion = await navigator.credentials.get({
            publicKey: PublicKeyCredential
                .parseRequestOptionsFromJSON(
                    reauth.publicKey
                )
        });

        if (!assertion) {
            throw new Error("USER_CANCELLED");
        }

        const creation = await request(
            base + "/reauth/finish",
            {
                credentialJson: JSON.stringify(
                    serializeAssertion(assertion)
                )
            },
            csrf
        );

        showPasskeyMessage(
            "새 인증기에 패스키를 등록해 주세요."
        );

        const credential = await navigator.credentials.create({
            publicKey: PublicKeyCredential
                .parseCreationOptionsFromJSON(
                    creation.publicKey
                )
        });

        if (!credential) {
            throw new Error("USER_CANCELLED");
        }

        finishAttempted = true;

        const result = await request(
            base + "/finish",
            {
                credentialJson: JSON.stringify(
                    serializeRegistration(credential)
                )
            },
            csrf
        );

        if (result.status !== "PASSKEY_ADDED") {
            throw new Error("UNEXPECTED_RESPONSE");
        }

        pending = false;

        passkeyAddForm.reset();

        const confirmed = await refreshWorkspace();

        if (confirmed) {
            showPasskeyMessage(
                "새 패스키가 등록되었습니다.",
                "success"
            );

        } else {
            showLoginMessage(
                "패스키 등록 후 인증 상태를 확인해 주세요."
            );
        }

    } catch (error) {
        await recoverManagement(
            error, base, csrf, pending, finishAttempted
        );

    } finally {
        setBusy(false);
    }
});

async function deleteManagedPasskey(item) {
    if (busy || passkeySection.hidden) {
        return;
    }

    if (!managementSupported()) {
        showPasskeyMessage(
            "WebAuthn을 지원하는 브라우저가 필요합니다.",
            "error"
        );

        return;
    }

    const username = activeUsername;

    const base = "/api/auth/passkeys/delete";

    let csrf = null;
    let pending = false;
    let finishAttempted = false;

    setBusy(true);

    try {
        const items = await request("/api/auth/passkeys");

        if (!Array.isArray(items) ||
            !items.some(
                value => value.credentialId === item.credentialId
            )) {

            throw new Error("CREDENTIAL_UNAVAILABLE");
        }

        if (items.length <= 1) {
            throw new Error("LAST_PASSKEY_REQUIRED");
        }

        if (!window.confirm(
            item.nickname +
            " 패스키의 서버 등록 정보를 삭제하시겠습니까?\n" +
            "삭제 후 다시 로그인해야 합니다."
        )) {
            showPasskeyMessage("삭제를 취소했습니다.");

            return;
        }

        csrf = await request("/api/auth/csrf");

        pending = true;

        const start = await request(
            base + "/start",
            { credentialId: item.credentialId },
            csrf
        );

        const options = structuredClone(start.publicKey);

        const survivors = (
            options.allowCredentials || []
        ).filter(descriptor =>
            descriptor.id !== item.credentialId &&
            items.some(
                value => value.credentialId === descriptor.id
            )
        );

        if (survivors.length === 0) {
            throw new Error("SURVIVING_PASSKEY_REQUIRED");
        }

        options.allowCredentials = survivors;

        showPasskeyMessage(
            "삭제하지 않을 다른 패스키로 본인 확인을 완료해 주세요."
        );

        const assertion = await navigator.credentials.get({
            publicKey: PublicKeyCredential
                .parseRequestOptionsFromJSON(options)
        });

        if (!assertion) {
            throw new Error("USER_CANCELLED");
        }

        finishAttempted = true;

        const result = await request(
            base + "/finish",
            {
                credentialJson: JSON.stringify(
                    serializeAssertion(assertion)
                )
            },
            csrf
        );

        if (result.status !== "PASSKEY_DELETED" ||
            result.reauthenticationRequired !== true) {

            throw new Error("UNEXPECTED_RESPONSE");
        }

        pending = false;

        lockWorkspace(
            "패스키가 삭제되었습니다. 보안을 위해 다시 로그인해 주세요.",
            "success"
        );

        loginUsername.value = username || "";

        showLoginMessage(
            "남아 있는 패스키로 다시 인증해 주세요."
        );

    } catch (error) {
        await recoverManagement(
            error, base, csrf, pending, finishAttempted
        );

    } finally {
        setBusy(false);
    }
}

// Revalidate displayed private content when the page
// becomes active and periodically while it remains visible.

async function verifyVisibleSession() {
    if (busy ||
        document.visibilityState !== "visible" ||
        privateSection.hidden) {

        return;
    }

    setBusy(true);

    try {
        const me = await request("/api/auth/me");

        if (me.authenticated !== true ||
            me.username !== activeUsername) {

            throw new Error("SESSION_INVALIDATED");
        }

    } catch (error) {
        lockWorkspace(
            error.status === 401 ||
            error.message === "SESSION_INVALIDATED"
                ? "인증 세션이 종료되었습니다. 다시 로그인해 주세요."
                : "인증 상태를 확인하지 못했습니다. 자료를 숨깁니다.",
            "error"
        );

    } finally {
        setBusy(false);
    }
}

document.addEventListener(
    "visibilitychange",
    verifyVisibleSession
);

window.addEventListener(
    "focus",
    verifyVisibleSession
);

window.setInterval(
    verifyVisibleSession,
    30000
);

// The initial page contains no private data.
checkSession();