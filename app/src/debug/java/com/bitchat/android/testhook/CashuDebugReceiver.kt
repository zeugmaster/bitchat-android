package com.bitchat.android.testhook

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Base64
import android.util.Log
import com.bitchat.android.cashu.CashuAttestationVerifier
import com.bitchat.android.cashu.CashuDeviceAttestor
import com.bitchat.android.cashu.CashuPaymentPayload
import com.bitchat.android.cashu.CashuWallet
import com.bitchat.android.model.PeerCapabilities
import com.bitchat.android.service.MeshServiceHolder
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.json.JSONObject

/**
 * Debug-only ADB hook for the Cashu wallet, so payments can be driven from host scripts:
 *
 *   adb shell am broadcast -n com.bitchat.droid/com.bitchat.android.testhook.CashuDebugReceiver \
 *     --es script "mint=https://…;fund=2100;wallet;selftest;pay=300"
 *
 * Steps run in order; progress is logged under the CASHUDBG tag.
 */
class CashuDebugReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val script = intent.getStringExtra("script") ?: return
        val app = context.applicationContext
        val pending = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            for (step in script.split(";")) {
                val argument = step.substringAfter("=", "")
                log("step ${step.take(80)}")
                try {
                    when (step.substringBefore("=")) {
                        "mint" -> app.getSharedPreferences("cashu_debug", Context.MODE_PRIVATE).edit().putString("mint", argument).commit()
                        "fund" -> {
                            CashuWallet.fundingInvoice(app, argument.toLong())
                            var minted = 0L
                            repeat(30) { if (minted == 0L) { delay(1000); minted = runCatching { CashuWallet.claimFunding(app) }.getOrDefault(0) } }
                            log("minted $minted")
                        }
                        "wallet" -> {
                            runCatching { CashuWallet.refreshMintKeys(app) }.onFailure { log("refresh failed: $it") }
                            log("settled ${runCatching { CashuWallet.settle(app) }.getOrElse { log("settle failed: $it"); 0 }}")
                            log("summary ${CashuWallet.summary(app)}")
                        }
                        "selftest" -> {
                            val key = MeshServiceHolder.getUnifiedOrCreate(app).getStaticNoisePublicKey()!!
                            val id = "00".repeat(16)
                            val nonce = ByteArray(32)
                            val challenge = CashuAttestationVerifier.challenge(id, nonce, key, key)
                            val digest = CashuAttestationVerifier.paymentDigest(id, "cashuAtest", nonce, key, key)
                            val attestation = CashuDeviceAttestor.attestation(challenge)
                            val payload = CashuPaymentPayload(id, "cashuAtest", attestation, CashuDeviceAttestor.sign(challenge, digest), null, nonce)
                            CashuDeviceAttestor.discard(challenge)
                            CashuAttestationVerifier.verify(CashuPaymentPayload.decode(payload.encode())!!, key, key, com.bitchat.android.cashu.CashuRevocations.load(app))
                            log("selftest ok")
                            val fixture = JSONObject().put("senderNoiseKey", Base64.encodeToString(key, Base64.NO_WRAP))
                                .put("receiverNoiseKey", Base64.encodeToString(key, Base64.NO_WRAP))
                                .put("payload", JSONObject(String(payload.encode())))
                            java.io.File(app.cacheDir, "cashu_fixture.json").writeText(fixture.toString())
                        }
                        "verify" -> {
                            val fixture = JSONObject(java.io.File(app.cacheDir, argument).readText())
                            CashuAttestationVerifier.verify(
                                CashuPaymentPayload.decode(fixture.getJSONObject("payload").toString().toByteArray())!!,
                                Base64.decode(fixture.getString("senderNoiseKey"), Base64.DEFAULT),
                                Base64.decode(fixture.getString("receiverNoiseKey"), Base64.DEFAULT),
                                com.bitchat.android.cashu.CashuRevocations.load(app)
                            )
                            log("verify ok $argument")
                        }
                        "pay" -> {
                            val mesh = MeshServiceHolder.getUnifiedOrCreate(app)
                            var target: String? = null
                            repeat(90) {
                                if (target == null) {
                                    target = mesh.getPeerNicknames().keys.firstOrNull {
                                        mesh.getPeerInfo(it)?.capabilities?.contains(PeerCapabilities.CASHU_OFFLINE_PAY) == true
                                    }
                                    target?.let { if (!mesh.hasEstablishedSession(it)) { mesh.initiateNoiseHandshake(it); target = null } }
                                    if (target == null) delay(1000)
                                }
                            }
                            val peer = target
                            if (peer == null) log("no capable peer") else {
                                log("paying $argument to $peer")
                                com.bitchat.android.cashu.CashuPayments.instance?.pay(argument.toLong(), peer) ?: log("app not running")
                            }
                        }
                        "peers" -> {
                            val mesh = MeshServiceHolder.getUnifiedOrCreate(app)
                            repeat(argument.toIntOrNull() ?: 1) {
                                log("peers " + mesh.getPeerNicknames().map { (id, nick) ->
                                    "$id $nick caps=${mesh.getPeerInfo(id)?.capabilities?.rawValue} session=${mesh.hasEstablishedSession(id)}"
                                })
                                delay(3000)
                            }
                        }
                        "sleep" -> delay(argument.toLong() * 1000)
                        else -> log("unknown step")
                    }
                } catch (e: Exception) {
                    log("step ${step.take(40)} failed: $e")
                }
            }
            log("script done")
            pending.finish()
        }
    }

    private fun log(message: String) = Log.i("CASHUDBG", message)
}
