package com.bitchat.android.cashu

import android.content.Context
import android.os.SystemClock
import android.util.Log
import com.bitchat.android.BuildConfig
import com.bitchat.android.mesh.MeshService
import com.bitchat.android.model.BitchatMessage
import com.bitchat.android.model.PeerCapabilities
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.Date
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Glue between the chat UI, the mesh transport and the Cashu wallet: `/pay <sats>` sends
 * device-attested ecash over the Noise session, incoming payments are verified offline and
 * parked until the mint is reachable.
 */
class CashuPayments(
    private val context: Context,
    private val scope: CoroutineScope,
    private val mesh: () -> MeshService,
    /** Shows a system line in the conversation the user is looking at. */
    private val notify: (String) -> Unit,
    /** Shows an incoming private message. */
    private val deliver: (BitchatMessage) -> Unit
) {
    /** IDs of unacknowledged outgoing payments (mirrors the wallet outbox). */
    private val outstanding = ConcurrentHashMap.newKeySet<String>()
    /** Double-spent tokens already reported to the user this session. */
    private val reported = ConcurrentHashMap.newKeySet<String>()
    private val settling = AtomicBoolean(false)
    private data class Request(val peerKey: ByteArray, val amount: Long?, val token: String?, val deadline: Long)
    private val requests = ConcurrentHashMap<String, Request>()
    private val challenges = CashuChallenges()
    private val receiving = Mutex()

    private fun debug(message: String) {
        if (BuildConfig.DEBUG) Log.i("CASHUDBG", message)
    }

    /**
     * Resumes unacknowledged payments and settles pending ecash. Does nothing (and contacts
     * nobody) until the wallet has been used once.
     */
    fun start() {
        instance = this
        if (!CashuWallet.exists(context)) return
        scope.launch(Dispatchers.IO) {
            runCatching { outstanding += CashuWallet.undelivered(context).keys }
        }
        settle()
    }

    // region Sending

    fun pay(amount: Long, peerID: String) {
        val service = mesh()
        val info = service.getPeerInfo(peerID)
        val peerKey = info?.noisePublicKey
        val myKey = service.getStaticNoisePublicKey()
        if (peerKey == null || myKey == null || !service.hasEstablishedSession(peerID)) {
            service.initiateNoiseHandshake(peerID)
            notify("no secure session with this peer yet — try again in a moment")
            return
        }
        if (info.capabilities?.contains(PeerCapabilities.CASHU_OFFLINE_PAY) != true) {
            notify("this peer's app can't receive attested ecash")
            return
        }
        if (amount !in 1..CashuWallet.MAX_OFFLINE_AMOUNT) { notify("invalid offline payment amount"); return }
        request(UUID.randomUUID().toString().replace("-", ""), peerID, peerKey, amount, null)
    }

    private fun request(id: String, peerID: String, peerKey: ByteArray, amount: Long?, token: String?) {
        val now = SystemClock.elapsedRealtime()
        requests.entries.removeAll { it.value.deadline < now }
        if (requests.size >= 64) { notify("too many pending payments"); return }
        requests[id] = Request(peerKey.copyOf(), amount, token, now + CashuTrust.CHALLENGE_MS)
        mesh().sendCashuPayment(peerID, CashuControl("request", id).encode())
    }

    private fun answerChallenge(message: CashuControl, peerID: String, peerKey: ByteArray, myKey: ByteArray) {
        val request = requests[message.id] ?: return
        if (!request.peerKey.contentEquals(peerKey) || request.deadline < SystemClock.elapsedRealtime() || !requests.remove(message.id, request)) return
        scope.launch(Dispatchers.IO) {
            val challenge = CashuAttestationVerifier.challenge(message.id, message.nonce!!, myKey, peerKey)
            try {
                val attestation = CashuDeviceAttestor.attestation(challenge)
                CashuAttestationVerifier.verifyAndroid(attestation, challenge, CashuRevocations.load(context), System.currentTimeMillis(), CashuAttestationVerifier.Policy())
                val token = request.token ?: CashuWallet.takeToken(context, request.amount!!, message.id, peerKey)
                outstanding += message.id
                val digest = CashuAttestationVerifier.paymentDigest(message.id, token, message.nonce, myKey, peerKey)
                val signature = CashuDeviceAttestor.sign(challenge, digest)
                val payload = CashuPaymentPayload(message.id, token, attestation, signature, null, message.nonce).encode()
                mesh().sendCashuPayment(peerID, payload)
                if (request.amount != null) notify("🥜 sent ${request.amount} sat ecash")
            } catch (e: Exception) {
                notify("payment failed: ${e.message}")
            } finally { CashuDeviceAttestor.discard(challenge) }
        }
    }

    fun onDelivered(paymentID: String) {
        requests.remove(paymentID)
        if (!outstanding.remove(paymentID)) return
        debug("delivered id=$paymentID")
        scope.launch(Dispatchers.IO) { CashuWallet.markDelivered(context, paymentID) }
    }

    /** Re-sends unacknowledged payments addressed to a peer that just (re)connected. */
    fun onSessionEstablished(peerID: String) {
        if (!CashuWallet.exists(context)) return
        val peerKey = mesh().getPeerInfo(peerID)?.noisePublicKey ?: return
        scope.launch(Dispatchers.IO) {
            for ((id, data) in runCatching { CashuWallet.undelivered(context) }.getOrDefault(emptyMap())) {
                outstanding += id
                val entry = CashuOutgoing.decode(data) ?: continue
                if (!entry.peerKey.contentEquals(peerKey)) continue
                request(id, peerID, peerKey, null, entry.token)
            }
        }
    }

    // endregion

    // region Receiving

    fun onPayment(peerID: String, data: ByteArray) {
        val service = mesh()
        if (data.size > 60_000 || !service.hasEstablishedSession(peerID)) return
        val senderKey = service.getPeerInfo(peerID)?.noisePublicKey ?: return
        val myKey = service.getStaticNoisePublicKey() ?: return
        CashuControl.decode(data)?.let { control ->
            runCatching {
                if (control.kind == "request") {
                    val nonce = challenges.issue(control.id, senderKey, SystemClock.elapsedRealtime())
                    service.sendCashuPayment(peerID, CashuControl("challenge", control.id, nonce).encode())
                } else answerChallenge(control, peerID, senderKey, myKey)
            }
            return
        }
        val payment = CashuPaymentPayload.decode(data) ?: return
        if (!payment.id.matches(Regex("[0-9a-f]{32}"))) return
        val sender = service.getPeerNicknames()[peerID] ?: "Unknown"
        scope.launch(Dispatchers.IO) {
            receiving.withLock {
                try {
                    // A previously accepted transfer can be acknowledged after challenge expiry/restart.
                    if (CashuWallet.hasReceived(context, payment.id, payment.token, senderKey)) {
                        service.sendCashuAck(peerID, payment.id)
                        return@withLock
                    }
                    val counter = CashuAttestationVerifier.verify(payment, senderKey, myKey, CashuRevocations.load(context))
                    challenges.consume(payment.id, senderKey, payment.nonce, SystemClock.elapsedRealtime())
                    counter?.let { CashuRevocations.advanceCounter(context, it.first, it.second) }
                    val amount = CashuWallet.acceptOffline(context, payment.token, payment.id, sender, senderKey)
                    service.sendCashuAck(peerID, payment.id)
                    val fee = CashuWallet.settleFee(context, payment.token)
                    deliver(BitchatMessage(
                        id = payment.id, sender = sender,
                        content = "🥜 $amount sat ecash · attested ${payment.att.platform} device · about ${amount - minOf(fee, amount)} sat after the mint fee, settles when online",
                        timestamp = Date(), isPrivate = true, senderPeerID = peerID
                    ))
                    settle()
                } catch (e: Exception) { notify("rejected ecash from $sender: ${e.message}") }
            }
        }
    }

    /** Swaps pending ecash at the mint if it is reachable; silent when offline. */
    fun settle() {
        if (!CashuWallet.exists(context) || !settling.compareAndSet(false, true)) return
        scope.launch(Dispatchers.IO) {
            try {
                val settled = runCatching { CashuWallet.settle(context) }.getOrDefault(0)
                debug("settle result $settled")
                if (settled > 0) notify("🥜 settled $settled sat into your wallet")
                for (bad in runCatching { CashuWallet.summary(context).doubleSpent }.getOrDefault(emptyList())) {
                    if (reported.add(bad.id)) notify("⚠️ ${bad.amount} sat ecash from ${bad.sender} was already spent — double-spend")
                }
            } finally {
                settling.set(false)
            }
        }
    }

    // endregion

    /** `/wallet` (status) and `/wallet fund <sats>` (Lightning invoice). */
    fun wallet(fund: Long?) {
        scope.launch(Dispatchers.IO) {
            try {
                if (fund != null) {
                    notify("pay this lightning invoice, then run /wallet:\n${CashuWallet.fundingInvoice(context, fund)}")
                    return@launch
                }
                // Everything that needs the network is best-effort so /wallet works offline.
                runCatching { CashuRevocations.refresh(context) }.onFailure { notify("attestation security data could not refresh: ${it.message}") }
                runCatching { CashuWallet.refreshMintKeys(context) }
                val minted = runCatching { CashuWallet.claimFunding(context) }.getOrDefault(0)
                val settled = runCatching { CashuWallet.settle(context) }.getOrDefault(0)
                val summary = CashuWallet.summary(context)
                val lines = mutableListOf("🥜 wallet: ${summary.balance} sat · ${android.net.Uri.parse(CashuWallet.mintUrl(context)).host}")
                if (minted > 0) lines += "topped up $minted sat"
                if (settled > 0) lines += "settled $settled sat"
                if (summary.pending > 0) lines += "${summary.pending} sat received offline, waiting to settle"
                if (outstanding.isNotEmpty()) lines += "${outstanding.size} sent payment(s) not yet delivered"
                lines += "offline payments: /pay <sats> in a private chat (max ${CashuWallet.MAX_OFFLINE_AMOUNT})"
                notify(lines.joinToString("\n"))
            } catch (e: Exception) {
                notify("wallet error: ${e.message}")
            }
        }
    }

    /** Wallet history, seed and attested keys go; the bare ecash stays (no seed restore). */
    suspend fun panicWipe() {
        CashuWallet.panicWipe(context)
        CashuDeviceAttestor.wipe()
    }

    companion object {
        /** Live instance for the debug-only ADB hook. */
        @Volatile
        var instance: CashuPayments? = null
            private set
    }
}
