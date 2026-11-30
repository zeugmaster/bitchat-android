package com.bitchat.android.cashu

import android.app.Application
import java.util.Base64
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.RuntimeEnvironment
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class CashuAttestationTest {
    private val fixture = JSONObject(javaClass.getResourceAsStream("/contracts/cashu-attestation-v2.json")!!.bufferedReader().readText())
    private fun bytes(name: String) = Base64.getDecoder().decode(fixture.getString(name))
    private val now get() = fixture.getLong("now")
    private val policy get() = CashuAttestationVerifier.Policy(
        androidRoots = setOf(fixture.getString("rootHash")), appleRoots = setOf(fixture.getString("rootHash")),
        iosAppIds = setOf(fixture.getString("iosAppID")), androidSignerDigests = setOf(fixture.getString("androidSigner")),
        grapheneKeys = setOf(fixture.getString("grapheneKey")), appleRootOverride = bytes("root")
    )
    private fun stock(): CashuPaymentPayload = CashuPaymentPayload.decode(fixture.getJSONArray("cases").getJSONObject(0).getJSONObject("payload").toString().toByteArray())!!
    private fun verify(payload: CashuPaymentPayload, revocations: CashuRevocations? = CashuRevocations(now, emptySet())) =
        CashuAttestationVerifier.verify(payload, bytes("sender"), bytes("receiver"), revocations, now, policy)

    @Test fun sharedAndroidAndAppleVectors() {
        val cases = fixture.getJSONArray("cases")
        for (i in 0 until cases.length()) {
            val case = cases.getJSONObject(i)
            val payment = CashuPaymentPayload.decode(case.getJSONObject("payload").toString().toByteArray())!!
            val result = runCatching { verify(payment) }
            assertEquals("${case.getString("name")}: ${result.exceptionOrNull()}", case.getBoolean("valid"), result.isSuccess)
            if (result.isSuccess && payment.att.platform == "ios") assertEquals(1L, result.getOrThrow()!!.second)
        }
    }

    @Test fun goldenHashesAndRecipientBinding() {
        val p = stock()
        assertEquals(fixture.getString("challengeHash"), CashuDleq.hex(CashuAttestationVerifier.challenge(p.id, p.nonce, bytes("sender"), bytes("receiver"))))
        assertEquals(fixture.getString("paymentHash"), CashuDleq.hex(CashuAttestationVerifier.paymentDigest(p.id, p.token, p.nonce, bytes("sender"), bytes("receiver"))))
        assertTrue(runCatching { verify(p.copy(token = "cashuAchanged")) }.isFailure)
        assertTrue(runCatching { verify(p.copy(nonce = ByteArray(32))) }.isFailure)
        assertTrue(runCatching { CashuAttestationVerifier.verify(p, bytes("receiver"), bytes("sender"), CashuRevocations(now, emptySet()), now, policy) }.isFailure)
        val encoded = JSONObject(String(p.encode())).put("v", 1).toString().toByteArray()
        assertNull(CashuPaymentPayload.decode(encoded))
    }

    @Test fun missingStaleFutureAndRevokedSecurityDataFailClosed() {
        val p = stock()
        assertTrue(runCatching { verify(p, null) }.isFailure)
        assertTrue(runCatching { verify(p, CashuRevocations(now - CashuTrust.MAX_OFFLINE_MS - 1, emptySet())) }.isFailure)
        assertTrue(runCatching { verify(p, CashuRevocations(now + 300_001, emptySet())) }.isFailure)
        val leaf = CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(p.att.certs[0])) as X509Certificate
        assertTrue(runCatching { verify(p, CashuRevocations(now, setOf(leaf.serialNumber.toString(16)))) }.isFailure)
        assertTrue(runCatching { CashuRevocations.parse("{}", now) }.isFailure)
        assertTrue(runCatching { CashuRevocations.parse("{\"entries\":{\"01\":{\"status\":\"UNKNOWN\"}}}", now) }.isFailure)
    }

    @Test fun challengeIsBoundedBoundToPeerAndSingleUse() {
        val store = CashuChallenges()
        val peer = bytes("sender")
        val nonce = store.issue("payment", peer, 0) { ByteArray(32) { 7 } }
        assertTrue(runCatching { store.consume("payment", bytes("receiver"), nonce, 1) }.isFailure)
        store.consume("payment", peer, nonce, 1)
        assertTrue(runCatching { store.consume("payment", peer, nonce, 2) }.isFailure)
        val expired = store.issue("expired", peer, 0) { nonce }
        assertTrue(runCatching { store.consume("expired", peer, expired, CashuTrust.CHALLENGE_MS + 1) }.isFailure)
        repeat(63) { store.issue("id$it", peer, 0) { nonce } }
        assertTrue(runCatching { store.issue("overflow", peer, 0) { nonce } }.isFailure)
    }

    @Test fun appleCounterMustStrictlyIncreaseAcrossCalls() {
        val context = RuntimeEnvironment.getApplication()
        CashuRevocations.advanceCounter(context, "synthetic", 1)
        assertTrue(runCatching { CashuRevocations.advanceCounter(context, "synthetic", 1) }.isFailure)
        assertTrue(runCatching { CashuRevocations.advanceCounter(context, "synthetic", 0) }.isFailure)
        CashuRevocations.advanceCounter(context, "synthetic", 3)
        assertTrue(runCatching { CashuRevocations.advanceCounter(context, "synthetic", 2) }.isFailure)
    }

    @Test fun controlWireAndLegacyOutboxPreserveRecipientAndToken() {
        val id = "00".repeat(16)
        val wire = "{\"v\":2,\"kind\":\"request\",\"id\":\"$id\"}".toByteArray()
        assertEquals(id, CashuControl.decode(wire)!!.id)
        assertNull(CashuControl.decode(String(wire).replace("\"v\":2", "\"v\":1").toByteArray()))
        val p = stock()
        val legacy = JSONObject().put("peerKey", fixture.getString("receiver"))
            .put("payload", Base64.getEncoder().encodeToString(JSONObject().put("token", p.token).toString().toByteArray())).toString().toByteArray()
        val recovered = CashuOutgoing.decode(legacy)!!
        assertArrayEquals(bytes("receiver"), recovered.peerKey)
        assertEquals(p.token, recovered.token)
        assertEquals(p.token, CashuOutgoing.decode(recovered.encode())!!.token)
        assertNull(CashuOutgoing.decode(p.token.toByteArray()))
        assertEquals(p.token, CashuOutgoing.token(p.token.toByteArray()))
    }
}
