/*
 * Zana passkeys (FE-87). Passkeys::script($nonce) puts it in the page; it binds to forms, with no inline handler.
 *
 *   <form method="post" action="/passkeys" data-passkey="register" data-passkey-options="/passkeys/options">
 *   <form method="post" action="/sign-in/passkey" data-passkey="sign-in" data-passkey-options="/sign-in/passkey/options">
 *
 * On submit it fetches the options (GET, JSON), asks the browser for the passkey, puts the answer in the field
 * "passkey" and submits the form, with its CSRF token. A sign-in form with a field whose autocomplete has
 * "webauthn" also offers the passkeys in that field's autofill. An element with data-passkey-error inside the form
 * shows a failure; the form gets data-passkey-state: unsupported, working, cancelled or failed.
 */
(function () {
    'use strict';

    if (window.zanaPasskeys) {
        return;
    }
    window.zanaPasskeys = true;

    var supported = typeof window.PublicKeyCredential === 'function' && !!navigator.credentials;

    function bytes(text) {
        var base64 = text.replace(/-/g, '+').replace(/_/g, '/');
        var binary = atob(base64 + '==='.slice((base64.length + 3) % 4));
        var out = new Uint8Array(binary.length);
        for (var i = 0; i < binary.length; i++) {
            out[i] = binary.charCodeAt(i);
        }
        return out.buffer;
    }

    function text(buffer) {
        if (!buffer) {
            return null;
        }
        var view = new Uint8Array(buffer);
        var binary = '';
        for (var i = 0; i < view.length; i++) {
            binary += String.fromCharCode(view[i]);
        }
        return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    function descriptors(list) {
        return (list || []).map(function (d) {
            return Object.assign({}, d, { id: bytes(d.id) });
        });
    }

    function creationOptions(json) {
        if (typeof PublicKeyCredential.parseCreationOptionsFromJSON === 'function') {
            return PublicKeyCredential.parseCreationOptionsFromJSON(json);
        }
        return Object.assign({}, json, {
            challenge: bytes(json.challenge),
            user: Object.assign({}, json.user, { id: bytes(json.user.id) }),
            excludeCredentials: descriptors(json.excludeCredentials)
        });
    }

    function requestOptions(json) {
        if (typeof PublicKeyCredential.parseRequestOptionsFromJSON === 'function') {
            return PublicKeyCredential.parseRequestOptionsFromJSON(json);
        }
        return Object.assign({}, json, {
            challenge: bytes(json.challenge),
            allowCredentials: descriptors(json.allowCredentials)
        });
    }

    function serialise(credential) {
        if (typeof credential.toJSON === 'function') {
            try {
                return JSON.stringify(credential.toJSON());
            } catch (e) {
                // Some browsers' toJSON() fails on an extension result: build it by hand.
            }
        }
        var r = credential.response;
        var response = { clientDataJSON: text(r.clientDataJSON) };
        if (r.attestationObject) {
            response.attestationObject = text(r.attestationObject);
            response.transports = typeof r.getTransports === 'function' ? r.getTransports() : [];
        } else {
            response.authenticatorData = text(r.authenticatorData);
            response.signature = text(r.signature);
            response.userHandle = text(r.userHandle);
        }
        return JSON.stringify({
            id: credential.id,
            rawId: text(credential.rawId),
            type: credential.type,
            authenticatorAttachment: credential.authenticatorAttachment || null,
            clientExtensionResults: {},
            response: response
        });
    }

    function options(form) {
        return fetch(form.getAttribute('data-passkey-options'), {
            method: 'GET',
            credentials: 'same-origin',
            headers: { Accept: 'application/json' }
        }).then(function (reply) {
            if (!reply.ok) {
                throw new Error('options ' + reply.status);
            }
            return reply.json();
        }).then(function (json) {
            return json.publicKey || json;
        });
    }

    function state(form, value, error) {
        form.setAttribute('data-passkey-state', value);
        var box = form.querySelector('[data-passkey-error]');
        if (box) {
            box.hidden = !error;
            if (error) {
                box.textContent = form.getAttribute('data-passkey-' + value + '-message') || box.getAttribute('data-passkey-error') || box.textContent;
            }
        }
    }

    function send(form, credential) {
        var field = form.querySelector('input[name="passkey"]');
        if (!field) {
            field = document.createElement('input');
            field.type = 'hidden';
            field.name = 'passkey';
            form.appendChild(field);
        }
        field.value = serialise(credential);
        HTMLFormElement.prototype.submit.call(form);
    }

    function failed(form, error) {
        var cancelled = error && (error.name === 'NotAllowedError' || error.name === 'AbortError');
        state(form, cancelled ? 'cancelled' : 'failed', true);
    }

    function bind(form) {
        var kind = form.getAttribute('data-passkey');
        var conditional = null;

        if (!supported) {
            state(form, 'unsupported', true);
            return;
        }

        form.addEventListener('submit', function (event) {
            event.preventDefault();
            if (conditional) {
                conditional.abort();
                conditional = null;
            }
            state(form, 'working', false);
            options(form).then(function (json) {
                return kind === 'register'
                    ? navigator.credentials.create({ publicKey: creationOptions(json) })
                    : navigator.credentials.get({ publicKey: requestOptions(json) });
            }).then(function (credential) {
                send(form, credential);
            }, function (error) {
                failed(form, error);
            });
        });

        var field = form.querySelector('input[autocomplete~="webauthn"]');
        if (kind !== 'sign-in' || !field || typeof PublicKeyCredential.isConditionalMediationAvailable !== 'function') {
            return;
        }
        PublicKeyCredential.isConditionalMediationAvailable().then(function (available) {
            if (!available) {
                return null;
            }
            conditional = new AbortController();
            var signal = conditional.signal;
            return options(form).then(function (json) {
                return navigator.credentials.get({ publicKey: requestOptions(json), mediation: 'conditional', signal: signal });
            });
        }).then(function (credential) {
            if (credential) {
                send(form, credential);
            }
        }, function () {
            // Aborted by a click on the button, or no passkey chosen: the button still works.
        });
    }

    function start() {
        var forms = document.querySelectorAll('form[data-passkey]');
        for (var i = 0; i < forms.length; i++) {
            bind(forms[i]);
        }
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', start);
    } else {
        start();
    }
})();
