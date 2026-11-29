package com.osahum.nestguard.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.ColorMatrix
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.osahum.nestguard.R
import com.osahum.nestguard.ui.theme.NestAmber
import com.osahum.nestguard.ui.theme.NestCyan

@Composable
private fun rememberMutedFilter(): ColorFilter = remember {
    ColorFilter.colorMatrix(ColorMatrix().apply { setToSaturation(0.18f) })
}

/**
 * Studio product render of Nest Guard (Flintstone) on a dark-mode-safe circular pedestal
 * with an optional state-tinted ambient halo.
 */
@Composable
fun NestGuardArtwork(
    modifier: Modifier = Modifier,
    size: Dp = 140.dp,
    accentColor: Color? = null,
    isOffline: Boolean = false,
) {
    val dark = nestIsDark()
    val pedestalBg = if (dark) Color(0xFF23272C) else MaterialTheme.colorScheme.surfaceContainerLow
    val pedestalRim = if (dark) Color.White.copy(alpha = 0.06f) else Color.Black.copy(alpha = 0.04f)
    val mutedFilter = if (isOffline) rememberMutedFilter() else null
    val activeAccent = if (!isOffline) accentColor else null

    Box(
        modifier = modifier.size(size),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val c = Offset(this.size.width / 2f, this.size.height / 2f)
            val r = this.size.minDimension / 2f

            // Grounded soft ceramic / obsidian pedestal
            drawCircle(
                color = pedestalBg,
                radius = r * 0.94f,
                center = c,
            )
            drawCircle(
                color = pedestalRim,
                radius = r * 0.94f,
                center = c,
                style = Stroke(width = 1.dp.toPx()),
            )

            // Subtle ambient state glow behind the hardware
            if (activeAccent != null) {
                drawCircle(
                    brush = Brush.radialGradient(
                        colorStops = arrayOf(
                            0.35f to activeAccent.copy(alpha = if (dark) 0.30f else 0.18f),
                            0.72f to activeAccent.copy(alpha = if (dark) 0.14f else 0.08f),
                            1.00f to Color.Transparent,
                        ),
                        center = c,
                        radius = r,
                    ),
                    radius = r,
                    center = c,
                )
                drawCircle(
                    color = activeAccent.copy(alpha = if (dark) 0.55f else 0.42f),
                    radius = r * 0.94f,
                    center = c,
                    style = Stroke(width = (size.value * 0.018f).coerceIn(1.5f, 2.5f).dp.toPx()),
                )
            }
        }

        Image(
            painter = painterResource(id = R.drawable.prod_nest_guard),
            contentDescription = null,
            contentScale = ContentScale.Fit,
            colorFilter = mutedFilter,
            modifier = Modifier
                .fillMaxSize()
                .padding(size * 0.07f)
                .alpha(if (isOffline) 0.48f else 1f),
        )
    }
}

/**
 * Studio product render of Nest Detect (Pinna).
 * Shows the companion magnet alongside the sensor for DOOR / WINDOW placements,
 * and the solo sensor for WALL placement.
 */
@Composable
fun NestDetectArtwork(
    modifier: Modifier = Modifier,
    size: Dp = 120.dp,
    placement: String = "DOOR",
    isOpen: Boolean = false,
    isOffline: Boolean = false,
) {
    val dark = nestIsDark()
    val isWall = placement.trim().equals("WALL", ignoreCase = true)
    val drawableRes = if (isWall) R.drawable.prod_nest_detect else R.drawable.prod_nest_detect_door
    val pedestalBg = if (dark) Color(0xFF23272C) else MaterialTheme.colorScheme.surfaceContainerLow
    val pedestalRim = if (dark) Color.White.copy(alpha = 0.06f) else Color.Black.copy(alpha = 0.04f)
    val mutedFilter = if (isOffline) rememberMutedFilter() else null
    val showOpenGlow = isOpen && !isOffline

    Box(
        modifier = modifier.size(size),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val c = Offset(this.size.width / 2f, this.size.height / 2f)
            val r = this.size.minDimension / 2f

            drawCircle(
                color = pedestalBg,
                radius = r * 0.94f,
                center = c,
            )
            drawCircle(
                color = if (showOpenGlow) {
                    NestAmber.copy(alpha = if (dark) 0.55f else 0.42f)
                } else {
                    pedestalRim
                },
                radius = r * 0.94f,
                center = c,
                style = Stroke(width = (if (showOpenGlow) 1.75.dp else 1.dp).toPx()),
            )

            if (showOpenGlow) {
                drawCircle(
                    brush = Brush.radialGradient(
                        colorStops = arrayOf(
                            0.15f to NestAmber.copy(alpha = if (dark) 0.30f else 0.20f),
                            0.68f to NestAmber.copy(alpha = if (dark) 0.12f else 0.08f),
                            1.00f to Color.Transparent,
                        ),
                        center = c,
                        radius = r,
                    ),
                    radius = r,
                    center = c,
                )
            }
        }

        Image(
            painter = painterResource(id = drawableRes),
            contentDescription = null,
            contentScale = ContentScale.Fit,
            colorFilter = mutedFilter,
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = size * 0.14f, vertical = size * 0.11f)
                .alpha(if (isOffline) 0.46f else 1f),
        )
    }
}

/**
 * Studio product render of Nest Tag (Nevis) on a calm ceramic / obsidian pedestal.
 * Desaturates cleanly when paused or inactive.
 */
@Composable
fun NestTagArtwork(
    modifier: Modifier = Modifier,
    size: Dp = 96.dp,
    active: Boolean = true,
) {
    val dark = nestIsDark()
    val pedestalBg = if (dark) Color(0xFF23272C) else MaterialTheme.colorScheme.surfaceContainerLow
    val pedestalRim = if (dark) Color.White.copy(alpha = 0.06f) else Color.Black.copy(alpha = 0.04f)
    val mutedFilter = if (!active) rememberMutedFilter() else null

    Box(
        modifier = modifier.size(size),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val c = Offset(this.size.width / 2f, this.size.height / 2f)
            val r = this.size.minDimension / 2f

            drawCircle(
                color = pedestalBg,
                radius = r * 0.94f,
                center = c,
            )
            drawCircle(
                color = pedestalRim,
                radius = r * 0.94f,
                center = c,
                style = Stroke(width = 1.dp.toPx()),
            )
            if (active) {
                drawCircle(
                    brush = Brush.radialGradient(
                        colorStops = arrayOf(
                            0.10f to NestCyan.copy(alpha = if (dark) 0.16f else 0.09f),
                            0.72f to Color.Transparent,
                        ),
                        center = c,
                        radius = r * 0.92f,
                    ),
                    radius = r * 0.92f,
                    center = c,
                )
            }
        }

        Image(
            painter = painterResource(id = R.drawable.prod_nest_tag),
            contentDescription = null,
            contentScale = ContentScale.Fit,
            colorFilter = mutedFilter,
            modifier = Modifier
                .fillMaxSize()
                .padding(size * 0.12f)
                .alpha(if (active) 1f else 0.45f),
        )
    }
}

/**
 * Studio product render of Nest Tag tapping on Nest Guard with its glowing cyan ring.
 */
@Composable
fun NestTagOnGuardArtwork(
    modifier: Modifier = Modifier,
    size: Dp = 180.dp,
) {
    val dark = nestIsDark()
    val pedestalBg = if (dark) Color(0xFF22262B) else MaterialTheme.colorScheme.surfaceContainerLow
    val pedestalRim = if (dark) Color.White.copy(alpha = 0.06f) else Color.Black.copy(alpha = 0.04f)

    Box(
        modifier = modifier.size(size),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val c = Offset(this.size.width / 2f, this.size.height / 2f)
            val r = this.size.minDimension / 2f

            drawCircle(
                color = pedestalBg,
                radius = r * 0.92f,
                center = c,
            )
            drawCircle(
                brush = Brush.radialGradient(
                    colorStops = arrayOf(
                        0.30f to NestCyan.copy(alpha = if (dark) 0.24f else 0.14f),
                        0.72f to NestCyan.copy(alpha = if (dark) 0.10f else 0.05f),
                        1.00f to Color.Transparent,
                    ),
                    center = c,
                    radius = r,
                ),
                radius = r,
                center = c,
            )
            drawCircle(
                color = pedestalRim,
                radius = r * 0.92f,
                center = c,
                style = Stroke(width = 1.dp.toPx()),
            )
        }

        Image(
            painter = painterResource(id = R.drawable.prod_nest_tag_on_guard),
            contentDescription = null,
            contentScale = ContentScale.Fit,
            modifier = Modifier
                .fillMaxSize()
                .padding(size * 0.07f),
        )
    }
}
