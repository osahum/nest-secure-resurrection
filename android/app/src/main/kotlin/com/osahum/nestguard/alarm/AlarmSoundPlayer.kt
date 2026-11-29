package com.osahum.nestguard.alarm

import android.content.Context
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioTrack
import android.os.Build
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.PI
import kotlin.math.sin

/**
 * Synthesizes an unmistakable, classic Nest-style urgent alarm pulse using USAGE_ALARM
 * plus a synchronized tactile vibration cadence.
 */
object AlarmSoundPlayer {
    private val playing = AtomicBoolean(false)
    @Volatile
    private var playThread: Thread? = null
    @Volatile
    private var vibrator: Vibrator? = null

    fun startAlarm(context: Context, urgent: Boolean = true) {
        if (!playing.compareAndSet(false, true)) return

        val appCtx = context.applicationContext
        val vib = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val vm = appCtx.getSystemService(Context.VIBRATOR_MANAGER_SERVICE) as? VibratorManager
            vm?.defaultVibrator
        } else {
            @Suppress("DEPRECATION")
            appCtx.getSystemService(Context.VIBRATOR_SERVICE) as? Vibrator
        }
        vibrator = vib
        try {
            val timings = if (urgent) longArrayOf(0, 420, 180, 420, 480) else longArrayOf(0, 220, 780)
            val amps = if (urgent) intArrayOf(0, 255, 0, 255, 0) else intArrayOf(0, 180, 0)
            vib?.vibrate(VibrationEffect.createWaveform(timings, amps, 0))
        } catch (_: Exception) {
        }

        playThread = Thread({
            val sampleRate = 22050
            val cycleSamples = sampleRate // 1.0s cycle
            val pcm = ShortArray(cycleSamples)
            // Classic Nest-inspired urgent dual-tone chirp: two crisp 240ms bursts in 1.0s
            for (i in 0 until cycleSamples) {
                val t = i.toDouble() / sampleRate
                val inFirstBurst = t in 0.0..0.24
                val inSecondBurst = t in 0.34..0.58
                val amp = if (urgent && (inFirstBurst || inSecondBurst)) {
                    val f1 = 2350.0
                    val f2 = 2960.0
                    val env = 0.85
                    ((sin(2.0 * PI * f1 * t) * 0.55 + sin(2.0 * PI * f2 * t) * 0.45) * env * Short.MAX_VALUE).toInt()
                } else if (!urgent && t in 0.0..0.16) {
                    // Entry countdown beep: single clean amber chirp once per second
                    (sin(2.0 * PI * 1760.0 * t) * 0.55 * Short.MAX_VALUE).toInt()
                } else {
                    0
                }
                pcm[i] = amp.coerceIn(Short.MIN_VALUE.toInt(), Short.MAX_VALUE.toInt()).toShort()
            }

            val attrs = AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_ALARM)
                .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                .build()
            val format = AudioFormat.Builder()
                .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                .setSampleRate(sampleRate)
                .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
                .build()
            val bufBytes = maxOf(
                AudioTrack.getMinBufferSize(sampleRate, AudioFormat.CHANNEL_OUT_MONO, AudioFormat.ENCODING_PCM_16BIT),
                pcm.size * 2,
            )

            var track: AudioTrack? = null
            try {
                track = AudioTrack.Builder()
                    .setAudioAttributes(attrs)
                    .setAudioFormat(format)
                    .setBufferSizeInBytes(bufBytes)
                    .setTransferMode(AudioTrack.MODE_STREAM)
                    .build()
                track.play()
                while (playing.get() && !Thread.currentThread().isInterrupted) {
                    track.write(pcm, 0, pcm.size)
                }
            } catch (_: Exception) {
            } finally {
                try {
                    track?.stop()
                    track?.release()
                } catch (_: Exception) {
                }
            }
        }, "NestAlarmAudio").apply {
            isDaemon = true
            start()
        }
    }

    fun stopAlarm() {
        playing.set(false)
        playThread?.interrupt()
        playThread = null
        try {
            vibrator?.cancel()
        } catch (_: Exception) {
        }
        vibrator = null
    }
}
