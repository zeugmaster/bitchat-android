package com.bitchat.android.cashu

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.bouncycastle.asn1.ASN1Boolean
import org.bouncycastle.asn1.ASN1Enumerated
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1Set
import org.bouncycastle.asn1.ASN1TaggedObject
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertPathValidator
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.util.Date
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

/** Hardware attestation is evidence of app/device integrity, not proof of coin deletion.
 * Version 2 uses receiver challenges, bounded trust data and the same policy as iOS.
 * See docs/cashu-attestation.md for platform differences and offline limits.
 */
data class CashuAttestation(val platform: String, val certs: List<ByteArray>, val authData: ByteArray?)

data class CashuPaymentPayload(
    val id: String,
    val token: String,
    val att: CashuAttestation,
    /** DER ECDSA P-256 signature by the attested key binding token and receiver. */
    val sig: ByteArray,
    /** App Attest assertion authenticator data (iOS only). */
    val sigAuthData: ByteArray?,
    val nonce: ByteArray
) {
    fun encode(): ByteArray {
        val attestation = JSONObject().put("p", att.platform).put("certs", JSONArray(att.certs.map(::b64)))
        att.authData?.let { attestation.put("authData", b64(it)) }
        val json = JSONObject().put("v", 2).put("kind", "payment").put("nonce", b64(nonce)).put("id", id).put("token", token).put("att", attestation).put("sig", b64(sig))
        sigAuthData?.let { json.put("sigAuthData", b64(it)) }
        return json.toString().toByteArray()
    }

    companion object {
        private fun b64(bytes: ByteArray) = Base64.encodeToString(bytes, Base64.NO_WRAP)
        private fun unb64(text: String) = Base64.decode(text, Base64.DEFAULT)

        fun decode(data: ByteArray): CashuPaymentPayload? = runCatching {
            val json = JSONObject(String(data))
            require(json.getInt("v") == 2 && json.getString("kind") == "payment")
            val attestation = json.getJSONObject("att")
            val certs = attestation.getJSONArray("certs")
            CashuPaymentPayload(
                id = json.getString("id"),
                token = json.getString("token"),
                att = CashuAttestation(
                    attestation.getString("p"),
                    (0 until certs.length()).map { unb64(certs.getString(it)) },
                    attestation.optString("authData").takeIf { it.isNotEmpty() }?.let(::unb64)
                ),
                sig = unb64(json.getString("sig")),
                sigAuthData = json.optString("sigAuthData").takeIf { it.isNotEmpty() }?.let(::unb64),
                nonce = unb64(json.getString("nonce")).also { require(it.size == 32) }
            )
        }.getOrNull()
    }
}

class CashuAttestationException(message: String) : Exception(message)

object CashuAttestationVerifier {
    data class Policy(
        val androidRoots: Set<String> = setOf(
            "cedb1cb6dc896ae5ec797348bce9286753c2b38ee71ce0fbe34a9a1248800dfc",
            "6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0"
        ),
        val appleRoots: Set<String> = setOf("1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932"),
        val iosAppIds: Set<String> = setOf("L3N5LHJD5Y.chat.bitchat", "W285RX5S82.chat.bitchat.W285RX5S82"),
        val androidSignerDigests: Set<String> = setOf("3b03fa66a5451321100792f5b55a7b4966d5c8dc10c6daa40aa95ea489531bca"),
        val grapheneKeys: Set<String> = CashuTrust.grapheneKeys,
        val minAndroidVersion: Long = 43,
        val minAppleVersion: Long = 2,
        val appleRootOverride: ByteArray? = null
    )
    private val appleRoot: ByteArray = Base64.decode(
        "MIICITCCAaegAwIBAgIQC/O+DvHN0uD7jG5yH2IXmDAKBggqhkjOPQQDAzBSMSYwJAYDVQQDDB1BcHBsZSBBcHAgQXR0ZXN0YXRpb24gUm9vdCBDQTETMBEGA1UECgwKQXBwbGUgSW5jLjETMBEGA1UECAwKQ2FsaWZvcm5pYTAeFw0yMDAzMTgxODMyNTNaFw00NTAzMTUwMDAwMDBaMFIxJjAkBgNVBAMMHUFwcGxlIEFwcCBBdHRlc3RhdGlvbiBSb290IENBMRMwEQYDVQQKDApBcHBsZSBJbmMuMRMwEQYDVQQIDApDYWxpZm9ybmlhMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAERTHhmLW07ATaFQIEVwTtT4dyctdhNbJhFs/Ii2FdCgAHGbpphY3+d8qjuDngIN3WVhQUBHAoMeQ/cLiP1sOUtgjqK9auYen1mMEvRq9Sk3Jm5X8U62H+xTD3FE9TgS41o0IwQDAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBSskRBTM72+aEH/pwyp5frq5eWKoTAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwMDaAAwZQIwQgFGnByvsiVbpTKwSga0kP0e8EeDS4+sQmTvb7vn53O5+FRXgeLhpJ06ysC5PrOyAjEAp5U4xDgEgllF7En3VcE3iexZZtKeYnpqtijVoyFraWVIyd/dganmrduC1bmTBGwD",
        Base64.DEFAULT
    )
    private const val OID_APPLE_NONCE = "1.2.840.113635.100.8.2"
    private const val OID_ANDROID_KEY_DESCRIPTION = "1.3.6.1.4.1.11129.2.1.17"

    private fun sha256(data: ByteArray) = CashuDleq.sha256(data)

    fun enrollmentChallenge(noiseKey: ByteArray): ByteArray = sha256("bitchat-cashu-enroll-v2".toByteArray() + noiseKey)

    fun challenge(id: String, nonce: ByteArray, senderNoiseKey: ByteArray, receiverNoiseKey: ByteArray): ByteArray {
        require(id.matches(Regex("[0-9a-f]{32}")) && nonce.size == 32 && senderNoiseKey.size == 32 && receiverNoiseKey.size == 32)
        return sha256("bitchat-cashu-attest-v2".toByteArray() + id.toByteArray() + nonce + senderNoiseKey + receiverNoiseKey)
    }

    fun paymentDigest(id: String, token: String, nonce: ByteArray, senderNoiseKey: ByteArray, receiverNoiseKey: ByteArray): ByteArray =
        sha256("bitchat-cashu-pay-v2".toByteArray() + challenge(id, nonce, senderNoiseKey, receiverNoiseKey) + sha256(token.toByteArray()))

    /** Returns the Apple key fingerprint and assertion counter, if applicable. */
    fun verify(payload: CashuPaymentPayload, senderNoiseKey: ByteArray, receiverNoiseKey: ByteArray,
               revocations: CashuRevocations?, now: Long = System.currentTimeMillis(), policy: Policy = Policy()): Pair<String, Long>? {
        val challenge = challenge(payload.id, payload.nonce, senderNoiseKey, receiverNoiseKey)
        val digest = paymentDigest(payload.id, payload.token, payload.nonce, senderNoiseKey, receiverNoiseKey)
        val key: PublicKey
        val signed: ByteArray
        var counter: Pair<String, Long>? = null
        when (payload.att.platform) {
            "ios" -> {
                key = verifyApple(payload.att, enrollmentChallenge(senderNoiseKey), now, policy)
                val authData = payload.sigAuthData ?: fail("malformed assertion")
                val assertion = CashuAppleAuth.parse(authData, false)
                if (!isKnownApp(assertion.rpId, policy) || !assertion.rpId.contentEquals(payload.att.authData!!.copyOfRange(0, 32))) fail("unknown app")
                assertion.checkRelease(policy.minAppleVersion)
                if (assertion.counter <= 0) fail("invalid assertion counter")
                counter = CashuDleq.hex(sha256(key.encoded)) to assertion.counter
                // App Attest signs the nonce as an ECDSA message (SHA256withECDSA).
                signed = sha256(authData + digest)
            }
            "android" -> {
                key = verifyAndroid(payload.att, challenge, revocations, now, policy)
                signed = digest
            }
            else -> fail("malformed attestation")
        }
        val valid = runCatching {
            Signature.getInstance("SHA256withECDSA").run { initVerify(key); update(signed); verify(payload.sig) }
        }.getOrDefault(false)
        if (!valid) fail("payment is not signed by the attested device")
        return counter
    }

    private fun fail(message: String): Nothing = throw CashuAttestationException(message)

    private fun number(value: BigInteger): Long {
        if (value.signum() < 0 || value.bitLength() > 63) fail("invalid attestation integer")
        return value.toLong()
    }

    private fun isKnownApp(rpIdHash: ByteArray, policy: Policy) = policy.iosAppIds.any { sha256(it.toByteArray()).contentEquals(rpIdHash) }

    private fun verifyChain(ders: List<ByteArray>, roots: Set<String>, now: Long, apple: Boolean = false): List<X509Certificate> {
        if (ders.size !in 2..8 || ders.any { it.size > 16_384 }) fail("malformed attestation")
        val factory = CertificateFactory.getInstance("X.509")
        val chain = ders.map { der ->
            val input = ByteArrayInputStream(der)
            (factory.generateCertificate(input) as X509Certificate).also { if (input.available() != 0) fail("trailing certificate data") }
        }
        if (CashuDleq.hex(sha256(chain.last().encoded)) !in roots) fail("untrusted root")
        if (chain.map { CashuDleq.hex(sha256(it.encoded)) }.toSet().size != chain.size) fail("repeated certificate")
        // Apple credential certificates are short-lived: bound enrollment age independently.
        val validationTime = if (apple) {
            val issued = chain.first().notBefore.time
            if (issued > now + 300_000 || now - issued > CashuTrust.MAX_OFFLINE_MS) fail("Apple enrollment expired; open wallet online")
            chain.drop(1).forEach { it.checkValidity(Date(now)) }
            maxOf(issued, minOf(now, chain.first().notAfter.time - 1))
        } else now
        val params = PKIXParameters(setOf(TrustAnchor(chain.last(), null))).apply {
            isRevocationEnabled = false // Google status list is checked separately, including while offline.
            date = Date(validationTime)
        }
        chain.last().checkValidity(Date(now))
        CertPathValidator.getInstance("PKIX").validate(factory.generateCertPath(chain.dropLast(1)), params)
        val key = chain.first().publicKey as? ECPublicKey ?: fail("invalid payment key")
        if (key.params.curve.field.fieldSize != 256) fail("invalid payment key")
        return chain
    }

    private fun verifyApple(att: CashuAttestation, challenge: ByteArray, now: Long, policy: Policy): PublicKey {
        val chain = verifyChain(att.certs + (policy.appleRootOverride ?: appleRoot), policy.appleRoots, now, apple = true)
        if (chain.drop(1).any { it.getExtensionValue(OID_APPLE_NONCE) != null }) fail("ambiguous Apple attestation")
        val leaf = chain[0]
        val authData = att.authData ?: fail("malformed attestation")
        val auth = CashuAppleAuth.parse(authData, true)
        val outer = leaf.getExtensionValue(OID_APPLE_NONCE) ?: fail("missing nonce")
        val sequence = ASN1Sequence.getInstance(ASN1OctetString.getInstance(outer).octets)
        if (sequence.size() != 1) fail("malformed nonce")
        val tagged = ASN1TaggedObject.getInstance(sequence.getObjectAt(0))
        if (tagged.tagNo != 1 || !ASN1OctetString.getInstance(tagged.explicitBaseObject).octets.contentEquals(sha256(authData + challenge))) fail("wrong enrollment identity")
        if (!isKnownApp(auth.rpId, policy)) fail("unknown app")
        auth.checkRelease(policy.minAppleVersion)
        val point = (leaf.publicKey as ECPublicKey).w
        val publicKey = byteArrayOf(4) + fixed(point.affineX.toByteArray()) + fixed(point.affineY.toByteArray())
        if (!auth.credential!!.contentEquals(sha256(publicKey))) fail("wrong credential")
        return leaf.publicKey
    }

    private fun fixed(value: ByteArray): ByteArray =
        if (value.size >= 32) value.copyOfRange(value.size - 32, value.size) else ByteArray(32 - value.size) + value

    internal fun verifyAndroid(att: CashuAttestation, challenge: ByteArray, revocations: CashuRevocations?, now: Long, policy: Policy): PublicKey {
        val chain = verifyChain(att.certs, policy.androidRoots, now)
        // Trust only the hardware-issued occurrence nearest the root. No child keys are accepted.
        if (chain.indexOfLast { it.getExtensionValue(OID_ANDROID_KEY_DESCRIPTION) != null } != 0) fail("extended attestation chain")
        (revocations ?: fail("open wallet online to refresh attestation security data")).check(chain, now)
        val leaf = chain[0]
        try {
            // KeyDescription ::= SEQUENCE { version, securityLevel, kmVersion, kmSecurityLevel,
            //   challenge, uniqueId, softwareEnforced, hardwareEnforced }
            val extension = leaf.getExtensionValue(OID_ANDROID_KEY_DESCRIPTION) ?: fail("malformed attestation")
            val description = ASN1Sequence.getInstance(ASN1OctetString.getInstance(extension).octets)
            if (description.size() != 8) fail("malformed key description")
            if (!ASN1OctetString.getInstance(description.getObjectAt(4)).octets.contentEquals(challenge)) {
                fail("attestation belongs to a different identity")
            }
            // attestationApplicationId [709]: SEQUENCE { SET OF { name, version }, SET OF signerDigest }
            val appId = tagged(description.getObjectAt(6), 709) ?: fail("sender is not running a recognized bitchat build")
            val parts = ASN1Sequence.getInstance(ASN1OctetString.getInstance(appId).octets)
            val appPackages = ASN1Set.getInstance(parts.getObjectAt(0))
            if (appPackages.size() != 1 || number(org.bouncycastle.asn1.ASN1Integer.getInstance(ASN1Sequence.getInstance(appPackages.getObjectAt(0)).getObjectAt(1)).value) < policy.minAndroidVersion) fail("outdated app")
            val packages = ASN1Set.getInstance(parts.getObjectAt(0)).map {
                String(ASN1OctetString.getInstance(ASN1Sequence.getInstance(it).getObjectAt(0)).octets)
            }
            val signers = ASN1Set.getInstance(parts.getObjectAt(1)).map { CashuDleq.hex(ASN1OctetString.getInstance(it).octets) }
            if (packages != listOf("com.bitchat.droid") || signers.isEmpty() || !policy.androidSignerDigests.containsAll(signers)) {
                fail("sender is not running a recognized bitchat build")
            }
            val securityLevel = number(ASN1Enumerated.getInstance(description.getObjectAt(1)).value)
            val keyLevel = number(ASN1Enumerated.getInstance(description.getObjectAt(3)).value)
            val hardware = description.getObjectAt(7)
            val root = tagged(hardware, 704)?.let(ASN1Sequence::getInstance) ?: fail("missing root of trust")
            if (root.size() != 4 || securityLevel !in 1..2 || keyLevel !in 1..2 || !ASN1Boolean.getInstance(root.getObjectAt(1)).isTrue) fail("untrusted device")
            val bootState = number(ASN1Enumerated.getInstance(root.getObjectAt(2)).value)
            val bootKey = ASN1OctetString.getInstance(root.getObjectAt(0)).octets
            if (bootState != 0L && !(bootState == 1L && CashuDleq.hex(bootKey) in policy.grapheneKeys)) fail("unrecognized operating system")
            fun integer(tag: Int): Long = tagged(hardware, tag)?.let { number(org.bouncycastle.asn1.ASN1Integer.getInstance(it).value) } ?: fail("missing platform security level")
            if (integer(702) != 0L) fail("payment key was not generated in secure hardware")
            if (integer(705) < 130000) fail("Android 13 or newer required")
            CashuTrust.checkPatch(integer(706), false, now)
            CashuTrust.checkPatch(integer(718), true, now)
            CashuTrust.checkPatch(integer(719), true, now)
        } catch (e: CashuAttestationException) {
            throw e
        } catch (e: Exception) {
            fail("malformed attestation")
        }
        return leaf.publicKey
    }

    /** Content of the `[tag] EXPLICIT` entry in an AuthorizationList. */
    private fun tagged(list: Any, tag: Int): ASN1Primitive? =
        ASN1Sequence.getInstance(list).map { ASN1TaggedObject.getInstance(it) }
            .filter { it.tagNo == tag }.also { if (it.size > 1) fail("duplicate authorization") }
            .singleOrNull()?.explicitBaseObject?.toASN1Primitive()
}

/** Fresh hardware keys; offline creation requires available platform attestation certificates. */
object CashuDeviceAttestor {
    private const val PREFIX = "bitchat_cashu_attest_"

    private fun alias(challenge: ByteArray) = PREFIX + CashuDleq.hex(CashuDleq.sha256(challenge)).take(16)

    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    /** Generates a fresh payment key attested to this receiver challenge. */
    fun attestation(challenge: ByteArray): CashuAttestation {
        val alias = alias(challenge)
        val store = keyStore()
        if (store.containsAlias(alias)) store.deleteEntry(alias)
        run {
            val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge(challenge)
                .build()
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply { initialize(spec) }.generateKeyPair()
        }
        return CashuAttestation("android", store.getCertificateChain(alias).map { it.encoded }, null)
    }

    fun sign(challenge: ByteArray, digest: ByteArray): ByteArray =
        Signature.getInstance("SHA256withECDSA").run {
            initSign(keyStore().getKey(alias(challenge), null) as PrivateKey)
            update(digest)
            sign()
        }

    fun discard(challenge: ByteArray) { runCatching { keyStore().deleteEntry(alias(challenge)) } }

    /** Drops every attested key (panic wipe / identity reset). */
    fun wipe() {
        runCatching {
            val store = keyStore()
            store.aliases().toList().filter { it.startsWith(PREFIX) }.forEach(store::deleteEntry)
        }
    }
}
