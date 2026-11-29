package com.osahum.nestguard.ui.theme

import android.app.Activity
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.core.view.WindowCompat

private val LightColorScheme = lightColorScheme(
    primary = NestCyanDeep,
    onPrimary = Color.White,
    primaryContainer = NestCyanTint,
    onPrimaryContainer = NestCyanDeep,
    secondary = NestSage,
    onSecondary = Color.White,
    secondaryContainer = NestSageTint,
    onSecondaryContainer = NestSage,
    tertiary = NestAmber,
    onTertiary = Color.White,
    tertiaryContainer = NestAmberTint,
    onTertiaryContainer = NestAmber,
    error = NestCrimson,
    onError = Color.White,
    errorContainer = NestCrimsonTint,
    onErrorContainer = NestCrimsonDeep,
    background = NestAlabaster,
    onBackground = NestInk,
    surface = NestPureWhite,
    onSurface = NestInk,
    surfaceVariant = NestSurfaceSubtle,
    onSurfaceVariant = NestInkMuted,
    outline = Color(0xFFCCC8BF),
    outlineVariant = NestHairline,
    surfaceContainerLowest = NestPureWhite,
    surfaceContainerLow = Color(0xFFF2F0EB),
    surfaceContainer = NestSurfaceSubtle,
    surfaceContainerHigh = Color(0xFFE5E2DB),
    surfaceContainerHighest = Color(0xFFDDD9D0),
)

private val DarkColorScheme = darkColorScheme(
    primary = NestCyan,
    onPrimary = Color(0xFF00242E),
    primaryContainer = Color(0xFF112F3B),
    onPrimaryContainer = Color(0xFFBCEFFF),
    secondary = NestSage,
    onSecondary = Color.White,
    secondaryContainer = Color(0xFF143329),
    onSecondaryContainer = Color(0xFF9DE6C4),
    tertiary = NestAmber,
    onTertiary = Color(0xFF2B1900),
    tertiaryContainer = Color(0xFF3B280D),
    onTertiaryContainer = Color(0xFFFFD8A1),
    error = NestCrimson,
    onError = Color.White,
    errorContainer = Color(0xFF3E1A18),
    onErrorContainer = Color(0xFFFFD5D2),
    background = NestSlateBg,
    onBackground = NestDarkInk,
    surface = NestSlateSurface,
    onSurface = NestDarkInk,
    surfaceVariant = NestSlateElevated,
    onSurfaceVariant = NestDarkInkMuted,
    outline = Color(0xFF474E57),
    outlineVariant = NestSlateHairline,
    surfaceContainerLowest = Color(0xFF0C0E10),
    surfaceContainerLow = Color(0xFF15181B),
    surfaceContainer = Color(0xFF22262B),
    surfaceContainerHigh = NestSlateElevated,
    surfaceContainerHighest = Color(0xFF343A42),
)

@Composable
fun NestGuardTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    val colorScheme = if (darkTheme) DarkColorScheme else LightColorScheme
    val view = LocalView.current
    if (!view.isInEditMode) {
        SideEffect {
            val window = (view.context as? Activity)?.window
            if (window != null) {
                val controller = WindowCompat.getInsetsController(window, view)
                controller.isAppearanceLightStatusBars = !darkTheme
                controller.isAppearanceLightNavigationBars = !darkTheme
            }
        }
    }

    MaterialTheme(
        colorScheme = colorScheme,
        typography = Typography,
        content = content,
    )
}
