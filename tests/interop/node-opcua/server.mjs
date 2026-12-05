// OPC UA server with push certificate management (OPC 10000-12), built on node-opcua. It stands in for
// a device of another vendor in the end-to-end tests, so that the operator is tested against a push
// implementation that does not share its OPC UA stack.
//
// Configuration through environment variables, the same as tests/OpcUaGdsPush.TestServer.App:
//   OPCUA_HOST_NAME              host name in the endpoint URL and the self-signed certificate
//   OPCUA_PORT                   TCP port (default 4840)
//   OPCUA_ADMIN_PASSWORD         password of the SecurityAdmin user "admin" (required)
//   OPCUA_PKI_ROOT               PKI directory (default /pki)
//   OPCUA_TRUSTED_CERTIFICATE_URLS, OPCUA_TRUSTED_CRL_URLS
//                                space separated URLs of DER certificates and CRLs the device trusts
//                                before the first push, for example the operator's CA and its CRL
import { X509Certificate, createHash, timingSafeEqual } from "node:crypto";
import { mkdir, readFile, readdir } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import {
    MessageSecurityMode,
    OPCUACertificateManager,
    OPCUAServer,
    SecurityPolicy,
    WellKnownRoles,
    makeRoles,
    nodesets,
} from "node-opcua";
import { installPushCertificateManagementOnServer } from "node-opcua-server-configuration";

const hostName = setting("OPCUA_HOST_NAME") ?? os.hostname();
const port = Number.parseInt(setting("OPCUA_PORT") ?? "4840", 10);
const password = setting("OPCUA_ADMIN_PASSWORD");
if (!password) {
    throw new Error("OPCUA_ADMIN_PASSWORD is required.");
}
const pkiRoot = setting("OPCUA_PKI_ROOT") ?? "/pki";

const serverPki = new OPCUACertificateManager({
    rootFolder: path.join(pkiRoot, "application"),
    automaticallyAcceptUnknownCertificate: false,
});
const userPki = new OPCUACertificateManager({
    rootFolder: path.join(pkiRoot, "user"),
    automaticallyAcceptUnknownCertificate: false,
});
await mkdir(pkiRoot, { recursive: true });
await serverPki.initialize();
await userPki.initialize();

for (const certificate of await downloadAll(setting("OPCUA_TRUSTED_CERTIFICATE_URLS"))) {
    await serverPki.trustCertificate(certificate);
}
for (const crl of await downloadAll(setting("OPCUA_TRUSTED_CRL_URLS"))) {
    await serverPki.addRevocationList(crl, "trusted");
}

const adminPassword = Buffer.from(password);
const server = new OPCUAServer({
    port,
    hostname: hostName,
    // The push certificate management puts these names into its CSRs, besides the machine's own names.
    alternateHostname: [hostName],
    resourcePath: "",
    nodeset_filename: [nodesets.standard],
    serverInfo: {
        applicationUri: `urn:${hostName}:opcua-gds-push:node-opcua`,
        productUri: "urn:opcua-gds-push:node-opcua-test-server",
        applicationName: { text: "OpcUaGdsPush node-opcua test server" },
    },
    serverCertificateManager: serverPki,
    userCertificateManager: userPki,
    allowAnonymous: false,
    securityModes: [MessageSecurityMode.SignAndEncrypt],
    // The ECC policy makes the server keep a NIST P-256 certificate next to the RSA one, so that
    // both certificate types can be pushed.
    securityPolicies: [
        SecurityPolicy.Basic256Sha256,
        SecurityPolicy.Aes128_Sha256_RsaOaep,
        SecurityPolicy.Aes256_Sha256_RsaPss,
        SecurityPolicy.ECC_nistP256,
    ],
    userManager: {
        isValidUser: (username, candidate) =>
            username === "admin" && candidate.length === adminPassword.length && timingSafeEqual(Buffer.from(candidate), adminPassword),
        getUserRoles: (username) =>
            username === "admin" ? makeRoles([WellKnownRoles.AuthenticatedUser, WellKnownRoles.SecurityAdmin]) : [],
    },
});

await server.initialize();
// ApplyChanges closes all channels once its response is sent (the node-opcua default).
await installPushCertificateManagementOnServer(server, { closeChannelsOnApplyChanges: true });
await server.start();

console.log(`Listening on ${server.getEndpointUrl()}`);
// The end-to-end tests read these lines to pin the bootstrap certificates, one per slot.
for (const file of await ownCertificateFiles(path.join(serverPki.rootDir, "own"))) {
    const certificate = new X509Certificate(await readFile(file));
    console.log(`BOOTSTRAP_FINGERPRINT ${createHash("sha256").update(certificate.raw).digest("hex").toUpperCase()}`);
}

for (const signal of ["SIGTERM", "SIGINT"]) {
    process.once(signal, async () => {
        console.log("Stopping.");
        await server.shutdown(1000);
        process.exit(0);
    });
}

async function ownCertificateFiles(directory) {
    const files = [];
    for (const entry of await readdir(directory, { withFileTypes: true, recursive: true })) {
        const parent = entry.parentPath ?? entry.path;
        if (entry.isFile() && path.basename(parent) === "certs" && /\.(pem|der)$/.test(entry.name)) {
            files.push(path.join(parent, entry.name));
        }
    }
    return files.sort();
}

function setting(name) {
    const value = process.env[name];
    return value && value.length > 0 ? value : undefined;
}

async function downloadAll(urls) {
    const result = [];
    for (const url of (urls ?? "").split(" ").filter((u) => u.length > 0)) {
        // The issuer may start after the device; retry for a while.
        for (let attempt = 1; ; attempt++) {
            try {
                const response = await fetch(url, { signal: AbortSignal.timeout(10_000) });
                if (!response.ok) {
                    throw new Error(`HTTP ${response.status}`);
                }
                result.push(Buffer.from(await response.arrayBuffer()));
                console.log(`Trusting ${url}`);
                break;
            } catch (error) {
                if (attempt >= 60) {
                    throw error;
                }
                console.log(`Waiting for ${url}: ${error.message}`);
                await new Promise((resolve) => setTimeout(resolve, 5000));
            }
        }
    }
    return result;
}
