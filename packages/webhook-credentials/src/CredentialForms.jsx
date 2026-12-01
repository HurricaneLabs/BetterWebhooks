import React from 'react';
import PropTypes from 'prop-types';

import Text from '@splunk/react-ui/Text';
import Select from '@splunk/react-ui/Select';
import ControlGroup from '@splunk/react-ui/ControlGroup';
import Message from '@splunk/react-ui/Message';

// Every field a credential form reads. Each form uses only its own type's fields.
const credShape = PropTypes.shape({
    username: PropTypes.string,
    password: PropTypes.string,
    header_name: PropTypes.string,
    header_value: PropTypes.string,
    hmac_secret: PropTypes.string,
    hmac_hash_function: PropTypes.string,
    hmac_digest_type: PropTypes.string,
    hmac_sig_header: PropTypes.string,
    hmac_time_header: PropTypes.string,
    oauth_client_id: PropTypes.string,
    oauth_client_secret: PropTypes.string,
    oauth_token_url: PropTypes.string,
    oauth_scope: PropTypes.string,
    oauth_extra_params: PropTypes.string,
});

const formPropTypes = {
    cred: credShape.isRequired,
    setCredential: PropTypes.func.isRequired,
};

function HTTPCredForm(props) {
    const handleChangeUsername = (event) => {
        const credential = {
            type: 'basic',
            username: event.target.value,
            password: props.cred.password,
        };
        props.setCredential(credential);
    };

    const handleChangePassword = (event) => {
        const credential = {
            type: 'basic',
            username: props.cred.username,
            password: event.target.value,
        };
        props.setCredential(credential);
    };
    return (
        <>
            <ControlGroup label="Username">
                <Text
                    value={props.cred.username}
                    autoComplete="off"
                    onChange={handleChangeUsername}
                />
            </ControlGroup>
            <ControlGroup label="Password" controlsLayout="fillJoin">
                <Text
                    value={props.cred.password}
                    passwordVisibilityToggle
                    type="password"
                    autoComplete="off"
                    canClear
                    onChange={handleChangePassword}
                />
            </ControlGroup>
        </>
    );
}

function HeaderCredForm(props) {
    const handleChangeHeaderName = (event) => {
        const credential = {
            type: 'header',
            header_name: event.target.value,
            header_value: props.cred.header_value,
        };
        props.setCredential(credential);
    };

    const handleChangeHeaderValue = (event) => {
        const credential = {
            type: 'header',
            header_name: props.cred.header_name,
            header_value: event.target.value,
        };
        props.setCredential(credential);
    };
    return (
        <>
            <ControlGroup label="Header Name" help="e.g. x-api-key">
                <Text
                    value={props.cred.header_name}
                    autoComplete="off"
                    onChange={handleChangeHeaderName}
                />
            </ControlGroup>
            <ControlGroup label="Header Value" controlsLayout="fillJoin">
                <Text
                    value={props.cred.header_value}
                    passwordVisibilityToggle
                    type="password"
                    autoComplete="off"
                    canClear
                    onChange={handleChangeHeaderValue}
                />
            </ControlGroup>
        </>
    );
}

function HMACForm(props) {
    const handleChangeSecret = (event) => {
        const credential = {
            type: 'hmac',
            hmac_secret: event.target.value,
            hmac_hash_function: props.cred.hmac_hash_function,
            hmac_digest_type: props.cred.hmac_digest_type,
            hmac_sig_header: props.cred.hmac_sig_header,
            hmac_time_header: props.cred.hmac_time_header,
        };
        props.setCredential(credential);
    };

    const handleChangeHashFunction = (event, { value }) => {
        const credential = {
            type: 'hmac',
            hmac_secret: props.cred.hmac_secret,
            hmac_hash_function: value,
            hmac_digest_type: props.cred.hmac_digest_type,
            hmac_sig_header: props.cred.hmac_sig_header,
            hmac_time_header: props.cred.hmac_time_header,
        };
        props.setCredential(credential);
    };

    const handleChangeDigestType = (event, { value }) => {
        const credential = {
            type: 'hmac',
            hmac_secret: props.cred.hmac_secret,
            hmac_hash_function: props.cred.hmac_hash_function,
            hmac_digest_type: value,
            hmac_sig_header: props.cred.hmac_sig_header,
            hmac_time_header: props.cred.hmac_time_header,
        };
        props.setCredential(credential);
    };

    const handleChangeSigHeader = (event) => {
        const credential = {
            type: 'hmac',
            hmac_secret: props.cred.hmac_secret,
            hmac_hash_function: props.cred.hmac_hash_function,
            hmac_digest_type: props.cred.hmac_digest_type,
            hmac_sig_header: event.target.value,
            hmac_time_header: props.cred.hmac_time_header,
        };
        props.setCredential(credential);
    };

    const handleChangeTimeHeader = (event) => {
        const credential = {
            type: 'hmac',
            hmac_secret: props.cred.hmac_secret,
            hmac_hash_function: props.cred.hmac_hash_function,
            hmac_digest_type: props.cred.hmac_digest_type,
            hmac_sig_header: props.cred.hmac_sig_header,
            hmac_time_header: event.target.value,
        };
        props.setCredential(credential);
    };
    return (
        <>
            <ControlGroup
                label="HMAC Secret"
                tooltip="This will be used by the Webhook receiver to verify the request"
            >
                <Text
                    value={props.cred.hmac_secret}
                    passwordVisibilityToggle
                    type="password"
                    autoComplete="off"
                    canClear
                    onChange={handleChangeSecret}
                />
            </ControlGroup>
            <ControlGroup label="Hash Function">
                <Select
                    defaultValue="sha1"
                    value={props.cred.hmac_hash_function}
                    onChange={handleChangeHashFunction}
                >
                    <Select.Option label="SHA1" value="sha1" />
                    <Select.Option label="SHA256" value="sha256" />
                    <Select.Option label="SHA512" value="sha512" />
                </Select>
            </ControlGroup>
            <ControlGroup
                label="Digest Type"
                tooltip="This is how the HMAC signature is encoded in the HTTP header. I usually see this base64-encoded, but I've added an option to send as a hex digest too in case a user needs it."
            >
                <Select value={props.cred.hmac_digest_type} onChange={handleChangeDigestType}>
                    <Select.Option label="Base64" value="b64" />
                    <Select.Option label="Hex digest" value="hex" />
                </Select>
            </ControlGroup>
            <ControlGroup
                label="HMAC Signature Header"
                tooltip="The HTTP header that the HMAC signature will be sent in"
                help="e.g. X-Sign"
            >
                <Text
                    value={props.cred.hmac_sig_header}
                    autoComplete="off"
                    onChange={handleChangeSigHeader}
                />
            </ControlGroup>
            <ControlGroup
                label="HMAC Timestamp Header"
                tooltip="The HTTP header that the HMAC timestamp will be sent in"
                help="Leave this blank to entirely skip using timestamp to compute the HMAC signature. Some services use timestamp, some don't."
            >
                <Text
                    value={props.cred.hmac_time_header}
                    autoComplete="off"
                    onChange={handleChangeTimeHeader}
                />
            </ControlGroup>
        </>
    );
}

function OAuthForm(props) {
    const handleChangeClientID = (event) => {
        const credential = {
            type: 'oauth',
            oauth_client_id: event.target.value,
            oauth_client_secret: props.cred.oauth_client_secret,
            oauth_token_url: props.cred.oauth_token_url,
            oauth_scope: props.cred.oauth_scope,
            oauth_extra_params: props.cred.oauth_extra_params,
        };
        props.setCredential(credential);
    };

    const handleChangeClientSecret = (event, { value }) => {
        const credential = {
            type: 'oauth',
            oauth_client_id: props.cred.oauth_client_id,
            oauth_client_secret: value,
            oauth_token_url: props.cred.oauth_token_url,
            oauth_scope: props.cred.oauth_scope,
            oauth_extra_params: props.cred.oauth_extra_params,
        };
        props.setCredential(credential);
    };

    const handleChangeTokenUrl = (event, { value }) => {
        const credential = {
            type: 'oauth',
            oauth_client_id: props.cred.oauth_client_id,
            oauth_client_secret: props.cred.oauth_client_secret,
            oauth_token_url: value,
            oauth_scope: props.cred.oauth_scope,
            oauth_extra_params: props.cred.oauth_extra_params,
        };
        props.setCredential(credential);
    };

    const handleChangeScope = (event) => {
        const credential = {
            type: 'oauth',
            oauth_client_id: props.cred.oauth_client_id,
            oauth_client_secret: props.cred.oauth_client_secret,
            oauth_token_url: props.cred.oauth_token_url,
            oauth_scope: event.target.value,
            oauth_extra_params: props.cred.oauth_extra_params,
        };
        props.setCredential(credential);
    };

    // From the second argument, so the clear button, which isn't the input, empties it
    const handleChangeExtraParams = (event, { value }) => {
        const credential = {
            type: 'oauth',
            oauth_client_id: props.cred.oauth_client_id,
            oauth_client_secret: props.cred.oauth_client_secret,
            oauth_token_url: props.cred.oauth_token_url,
            oauth_scope: props.cred.oauth_scope,
            oauth_extra_params: value,
        };
        props.setCredential(credential);
    };

    return (
        <>
            <ControlGroup label="Credential ID" tooltip="OAuth client credential ID (UUID)">
                <Text
                    value={props.cred.oauth_client_id}
                    type="text"
                    autoComplete="off"
                    canClear
                    onChange={handleChangeClientID}
                />
            </ControlGroup>
            <ControlGroup label="Credential secret" tooltip="OAuth client credential secret">
                <Text
                    value={props.cred.oauth_client_secret}
                    passwordVisibilityToggle
                    type="password"
                    autoComplete="off"
                    canClear
                    onChange={handleChangeClientSecret}
                />
            </ControlGroup>

            <ControlGroup
                label="Token URL"
                tooltip="Endpoint to retrieve the access token"
                help="e.g. https://login.microsoftonline.com/xxx/oauth2/v2.0/token"
            >
                <Text
                    value={props.cred.oauth_token_url}
                    autoComplete="off"
                    canClear
                    onChange={handleChangeTokenUrl}
                />
            </ControlGroup>
            <ControlGroup label="Scope" tooltip="Client credential scope (if any)">
                <Text
                    value={props.cred.oauth_scope}
                    autoComplete="off"
                    canClear
                    onChange={handleChangeScope}
                />
            </ControlGroup>
            <ControlGroup
                label="Extra token parameters"
                tooltip="Added to the token request, as name=value pairs joined by &"
                help="e.g. audience=https://api.example.com"
            >
                <Text
                    // A credential saved before this field existed has no such key
                    value={props.cred.oauth_extra_params || ''}
                    autoComplete="off"
                    canClear
                    onChange={handleChangeExtraParams}
                />
            </ControlGroup>
        </>
    );
}

function GenericCredForm(props) {
    return (
        <>
            {props.error && (
                <Message appearance="fill" type="error">
                    {props.error}
                </Message>
            )}
            {props.type === 'basic' && (
                <HTTPCredForm cred={props.cred} setCredential={props.setCredential} />
            )}
            {props.type === 'header' && (
                <HeaderCredForm cred={props.cred} setCredential={props.setCredential} />
            )}
            {props.type === 'hmac' && (
                <HMACForm cred={props.cred} setCredential={props.setCredential} />
            )}
            {props.type === 'oauth' && (
                <OAuthForm cred={props.cred} setCredential={props.setCredential} />
            )}
        </>
    );
}

HTTPCredForm.propTypes = formPropTypes;
HeaderCredForm.propTypes = formPropTypes;
HMACForm.propTypes = formPropTypes;
OAuthForm.propTypes = formPropTypes;
// Written out rather than spread from formPropTypes: eslint's prop-types rule stops
// checking a component whose propTypes contain a spread.
GenericCredForm.propTypes = {
    type: PropTypes.string,
    cred: credShape.isRequired,
    setCredential: PropTypes.func.isRequired,
    error: PropTypes.string,
};

export default GenericCredForm;
