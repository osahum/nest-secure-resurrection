package com.osahum.nestguard.ui.components

import android.content.Intent
import android.net.Uri
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.spring
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.rounded.Call
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.ColorMatrix
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.osahum.nestguard.R
import com.osahum.nestguard.model.ArmMode
import com.osahum.nestguard.model.EmergencyContact
import com.osahum.nestguard.ui.theme.NestAmber
import com.osahum.nestguard.ui.theme.NestAway
import com.osahum.nestguard.ui.theme.NestCrimson
import com.osahum.nestguard.ui.theme.NestHome
import com.osahum.nestguard.ui.theme.NestStone

// ───────────────────────── helpers ─────────────────────────

@Composable
fun nestIsDark(): Boolean = MaterialTheme.colorScheme.background.luminance() < 0.5f

/** A soft wash of [color] suitable for pill / badge backgrounds in both themes. */
@Composable
fun nestTint(color: Color): Color = color.copy(alpha = if (nestIsDark()) 0.20f else 0.12f)

/** The one colour that represents a security mode everywhere in the app. */
fun armModeColor(mode: ArmMode): Color = when (mode) {
    ArmMode.DISARMED -> NestStone
    ArmMode.HOME_AND_GUARDING -> NestHome
    ArmMode.AWAY_AND_GUARDING -> NestAway
}

// ───────────────────────── structure ─────────────────────────

/** Page header. Large for root tabs, compact (with back arrow) for detail screens. */
@Composable
fun NestTopBar(
    title: String,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    onBack: (() -> Unit)? = null,
    large: Boolean = onBack == null,
    actions: @Composable RowScope.() -> Unit = {},
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .statusBarsPadding()
            .heightIn(min = 60.dp)
            .padding(start = if (onBack != null) 6.dp else 20.dp, end = 10.dp, top = 6.dp, bottom = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (onBack != null) {
            IconButton(onClick = onBack, modifier = Modifier.size(46.dp)) {
                Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back")
            }
        }
        Column(modifier = Modifier.weight(1f).padding(start = if (onBack != null) 4.dp else 0.dp)) {
            Text(
                text = title,
                style = if (large) MaterialTheme.typography.headlineMedium else MaterialTheme.typography.titleLarge,
                color = MaterialTheme.colorScheme.onBackground,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (subtitle != null) {
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
        actions()
    }
}

/** Standard detail-screen frame: header + scrolling, evenly spaced content. */
@Composable
fun NestScreen(
    title: String,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    onBack: (() -> Unit)? = null,
    actions: @Composable RowScope.() -> Unit = {},
    content: @Composable ColumnScope.() -> Unit,
) {
    Column(modifier = modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
        NestTopBar(title = title, subtitle = subtitle, onBack = onBack, actions = actions)
        Column(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            content()
            Spacer(Modifier.height(28.dp))
        }
    }
}

/** Friendly sentence-case section title. Never ALL CAPS. */
@Composable
fun NestSectionHeader(
    title: String,
    modifier: Modifier = Modifier,
    trailing: (@Composable () -> Unit)? = null,
) {
    Row(
        modifier = modifier.fillMaxWidth().padding(start = 6.dp, end = 2.dp, top = 14.dp, bottom = 0.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = title,
            style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(1f),
        )
        trailing?.invoke()
    }
}

/** Ceramic surface that groups related rows. Soft shadow in light mode, no heavy borders. */
@Composable
fun NestGroupCard(
    modifier: Modifier = Modifier,
    containerColor: Color = MaterialTheme.colorScheme.surface,
    onClick: (() -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    val shape = RoundedCornerShape(22.dp)
    val shadow = if (nestIsDark()) 0.dp else 1.5.dp
    if (onClick != null) {
        Surface(
            onClick = onClick,
            modifier = modifier.fillMaxWidth(),
            shape = shape,
            color = containerColor,
            shadowElevation = shadow,
        ) { Column(content = content) }
    } else {
        Surface(
            modifier = modifier.fillMaxWidth(),
            shape = shape,
            color = containerColor,
            shadowElevation = shadow,
        ) { Column(content = content) }
    }
}

@Composable
fun NestInsetDivider(modifier: Modifier = Modifier, startInset: Dp = 16.dp) {
    Box(
        modifier = modifier
            .fillMaxWidth()
            .padding(start = startInset, end = 0.dp)
            .height(0.75.dp)
            .background(MaterialTheme.colorScheme.outlineVariant),
    )
}

// ───────────────────────── rows ─────────────────────────

@Composable
fun NestListRow(
    title: String,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    leading: (@Composable () -> Unit)? = null,
    trailing: (@Composable () -> Unit)? = null,
    trailingText: String? = null,
    showChevron: Boolean = true,
    destructive: Boolean = false,
    onClick: (() -> Unit)? = null,
) {
    val titleColor = if (destructive) NestCrimson else MaterialTheme.colorScheme.onSurface
    val base = modifier.fillMaxWidth().heightIn(min = 60.dp)
    val clickable = if (onClick != null) base.clickable(onClick = onClick) else base
    Row(
        modifier = clickable.padding(horizontal = 16.dp, vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (leading != null) {
            leading()
            Spacer(Modifier.width(14.dp))
        }
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.Medium),
                color = titleColor,
            )
            if (!subtitle.isNullOrBlank()) {
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        if (trailingText != null) {
            Spacer(Modifier.width(8.dp))
            Text(
                text = trailingText,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (trailing != null) {
            Spacer(Modifier.width(8.dp))
            trailing()
        }
        if (showChevron && onClick != null) {
            Icon(
                imageVector = Icons.AutoMirrored.Rounded.KeyboardArrowRight,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.6f),
                modifier = Modifier.padding(start = 2.dp).size(22.dp),
            )
        }
    }
}

@Composable
fun NestToggleRow(
    title: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    enabled: Boolean = true,
    leading: (@Composable () -> Unit)? = null,
) {
    NestListRow(
        title = title,
        subtitle = subtitle,
        leading = leading,
        modifier = modifier,
        showChevron = false,
        onClick = if (enabled) ({ onCheckedChange(!checked) }) else null,
        trailing = {
            Switch(
                checked = checked,
                onCheckedChange = if (enabled) onCheckedChange else null,
                enabled = enabled,
                colors = SwitchDefaults.colors(
                    checkedTrackColor = MaterialTheme.colorScheme.primary,
                    checkedThumbColor = Color.White,
                    uncheckedTrackColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                    uncheckedThumbColor = MaterialTheme.colorScheme.surface,
                    uncheckedBorderColor = Color.Transparent,
                ),
            )
        },
    )
}

/** A label row with a segmented control underneath – used for pathlight, chime, delays. */
@Composable
fun <T> NestChoiceRow(
    title: String,
    options: List<T>,
    selected: T,
    label: (T) -> String,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    enabled: Boolean = true,
) {
    Column(modifier = modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 14.dp)) {
        Text(
            text = title,
            style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.Medium),
            color = MaterialTheme.colorScheme.onSurface,
        )
        if (!subtitle.isNullOrBlank()) {
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Spacer(Modifier.height(10.dp))
        NestSegmentedControl(
            options = options,
            selected = selected,
            label = label,
            onSelect = onSelect,
            enabled = enabled,
        )
    }
}

// ───────────────────────── controls ─────────────────────────

/** Sliding-pill segmented control. Optional per-option icon and accent colour. */
@Composable
fun <T> NestSegmentedControl(
    options: List<T>,
    selected: T,
    label: (T) -> String,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    height: Dp = 44.dp,
    iconFor: ((T) -> ImageVector?)? = null,
    accentFor: ((T) -> Color)? = null,
) {
    val count = options.size.coerceAtLeast(1)
    val idx = options.indexOf(selected).coerceAtLeast(0)
    val outer = RoundedCornerShape(height / 2 * 0.62f + 6.dp)
    val inner = RoundedCornerShape(height / 2 * 0.62f + 3.dp)
    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(height)
            .clip(outer)
            .background(MaterialTheme.colorScheme.surfaceContainer)
            .padding(3.dp),
    ) {
        BoxWithConstraints(Modifier.fillMaxSize()) {
            val segW = maxWidth / count
            val offsetX by animateDpAsState(
                targetValue = segW * idx,
                animationSpec = spring(dampingRatio = 0.82f, stiffness = Spring.StiffnessMediumLow),
                label = "segOffset",
            )
            Box(
                modifier = Modifier
                    .offset(x = offsetX)
                    .width(segW)
                    .fillMaxSize()
                    .shadow(if (nestIsDark()) 0.dp else 1.5.dp, inner)
                    .background(
                        if (nestIsDark()) MaterialTheme.colorScheme.surfaceContainerHighest
                        else MaterialTheme.colorScheme.surface,
                        inner,
                    ),
            )
            Row(Modifier.fillMaxSize()) {
                options.forEachIndexed { i, opt ->
                    val isSel = i == idx
                    val accent = accentFor?.invoke(opt) ?: MaterialTheme.colorScheme.onSurface
                    val tint by animateColorAsState(
                        if (isSel) accent else MaterialTheme.colorScheme.onSurfaceVariant,
                        label = "segTint",
                    )
                    Row(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxSize()
                            .clip(inner)
                            .clickable(enabled = enabled) { onSelect(opt) },
                        horizontalArrangement = Arrangement.Center,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        val ic = iconFor?.invoke(opt)
                        if (ic != null) {
                            Icon(ic, contentDescription = null, tint = tint, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                        }
                        Text(
                            text = label(opt),
                            style = MaterialTheme.typography.labelLarge.copy(
                                fontWeight = if (isSel) FontWeight.SemiBold else FontWeight.Medium,
                            ),
                            color = tint,
                            maxLines = 1,
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun NestStatusPill(
    text: String,
    tint: Color,
    modifier: Modifier = Modifier,
    dot: Boolean = true,
) {
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(50))
            .background(nestTint(tint))
            .padding(horizontal = 10.dp, vertical = 5.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (dot) {
            Box(Modifier.size(6.dp).clip(CircleShape).background(tint))
            Spacer(Modifier.width(6.dp))
        }
        Text(
            text = text,
            style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
            color = tint,
            maxLines = 1,
        )
    }
}

@Composable
fun NestPrimaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    loading: Boolean = false,
    color: Color = MaterialTheme.colorScheme.primary,
) {
    Button(
        onClick = onClick,
        enabled = enabled && !loading,
        modifier = modifier.fillMaxWidth().height(54.dp),
        shape = RoundedCornerShape(27.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = color,
            contentColor = Color.White,
            disabledContainerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
            disabledContentColor = MaterialTheme.colorScheme.onSurfaceVariant,
        ),
        elevation = ButtonDefaults.buttonElevation(0.dp, 0.dp, 0.dp, 0.dp, 0.dp),
    ) {
        if (loading) {
            CircularProgressIndicator(
                modifier = Modifier.size(20.dp),
                strokeWidth = 2.dp,
                color = Color.White,
            )
        } else {
            Text(text, style = MaterialTheme.typography.labelLarge)
        }
    }
}

@Composable
fun NestSecondaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    color: Color = MaterialTheme.colorScheme.primary,
) {
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.fillMaxWidth().height(54.dp),
        shape = RoundedCornerShape(27.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = nestTint(color),
            contentColor = color,
            disabledContainerColor = MaterialTheme.colorScheme.surfaceContainer,
            disabledContentColor = MaterialTheme.colorScheme.onSurfaceVariant,
        ),
        elevation = ButtonDefaults.buttonElevation(0.dp, 0.dp, 0.dp, 0.dp, 0.dp),
    ) {
        Text(text, style = MaterialTheme.typography.labelLarge)
    }
}

@Composable
fun NestTextAction(text: String, onClick: () -> Unit, modifier: Modifier = Modifier, color: Color = MaterialTheme.colorScheme.primary) {
    TextButton(onClick = onClick, modifier = modifier) {
        Text(text, style = MaterialTheme.typography.labelLarge, color = color)
    }
}

// ───────────────────────── sheets ─────────────────────────

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NestBottomSheet(
    onDismiss: () -> Unit,
    title: String? = null,
    subtitle: String? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
        containerColor = MaterialTheme.colorScheme.surface,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp)
                .navigationBarsPadding()
                .padding(bottom = 20.dp),
        ) {
            if (title != null) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.headlineSmall,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
            if (subtitle != null) {
                Spacer(Modifier.height(4.dp))
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (title != null || subtitle != null) Spacer(Modifier.height(16.dp))
            content()
        }
    }
}

// ───────────────────────── small illustrations ─────────────────────────

/** Soft pastel initial avatar with a deterministic colour per name. */
@Composable
fun NestAvatar(name: String, modifier: Modifier = Modifier, size: Dp = 44.dp) {
    val palette = listOf(
        Color(0xFFE8B4A0), Color(0xFFA8C8B8), Color(0xFFB4C4E0), Color(0xFFDCC9A0),
        Color(0xFFC9B4D6), Color(0xFFA6CBD3),
    )
    val base = palette[(name.lowercase().hashCode() and 0x7fffffff) % palette.size]
    val bg = if (nestIsDark()) base.copy(alpha = 0.28f) else base.copy(alpha = 0.55f)
    Box(
        modifier = modifier.size(size).clip(CircleShape).background(bg),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = name.trim().take(1).uppercase().ifEmpty { "?" },
            style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
            color = if (nestIsDark()) Color.White else Color(0xFF2B2F33),
        )
    }
}

/** Miniature of the real Nest Detect with a calm pedestal and live open-status glow. */
@Composable
fun NestDetectVisual(
    isOpen: Boolean,
    isOffline: Boolean,
    modifier: Modifier = Modifier,
    size: Dp = 44.dp,
) {
    val dark = nestIsDark()
    val pedestalBg = if (dark) Color(0xFF23272C) else MaterialTheme.colorScheme.surfaceContainerLow
    val rim = when {
        isOpen && !isOffline -> NestAmber.copy(alpha = if (dark) 0.65f else 0.55f)
        dark -> Color.White.copy(alpha = 0.07f)
        else -> Color.Black.copy(alpha = 0.05f)
    }
    val mutedFilter = if (isOffline) {
        remember { ColorFilter.colorMatrix(ColorMatrix().apply { setToSaturation(0.18f) }) }
    } else {
        null
    }

    Box(
        modifier = modifier.size(size),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val c = Offset(this.size.width / 2f, this.size.height / 2f)
            val r = this.size.minDimension / 2f
            drawCircle(color = pedestalBg, radius = r - 0.5.dp.toPx(), center = c)
            if (isOpen && !isOffline) {
                drawCircle(
                    brush = Brush.radialGradient(
                        listOf(NestAmber.copy(alpha = if (dark) 0.32f else 0.22f), Color.Transparent),
                        center = c,
                        radius = r,
                    ),
                    radius = r,
                    center = c,
                )
            }
            drawCircle(
                color = rim,
                radius = r - 0.75.dp.toPx(),
                center = c,
                style = Stroke(width = (if (isOpen && !isOffline) 1.5.dp else 1.dp).toPx()),
            )
        }
        Image(
            painter = painterResource(id = R.drawable.prod_nest_detect),
            contentDescription = null,
            contentScale = ContentScale.Fit,
            colorFilter = mutedFilter,
            modifier = Modifier
                .fillMaxSize()
                .padding(vertical = size * 0.11f, horizontal = size * 0.16f)
                .alpha(if (isOffline) 0.45f else 1f),
        )
    }
}

/** Miniature Nest Guard puck thumbnail with a state-coloured outer ring. */
@Composable
fun NestGuardMiniBadge(
    armMode: ArmMode,
    isAlarming: Boolean,
    isOffline: Boolean,
    modifier: Modifier = Modifier,
    size: Dp = 44.dp,
) {
    val dark = nestIsDark()
    val ring = when {
        isAlarming -> NestCrimson
        isOffline -> NestStone.copy(alpha = 0.45f)
        armMode == ArmMode.DISARMED -> if (dark) Color(0xFF474E56) else Color(0xFFD5D1C9)
        else -> armModeColor(armMode)
    }
    val pedestalBg = if (dark) Color(0xFF23272C) else MaterialTheme.colorScheme.surfaceContainerLow
    val showAccentGlow = !isOffline && (isAlarming || armMode != ArmMode.DISARMED)
    val mutedFilter = if (isOffline) {
        remember { ColorFilter.colorMatrix(ColorMatrix().apply { setToSaturation(0.18f) }) }
    } else {
        null
    }

    Box(
        modifier = modifier.size(size),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val c = Offset(this.size.width / 2f, this.size.height / 2f)
            val r = this.size.minDimension / 2f
            val ringStroke = (size.value * 0.048f).coerceIn(1.75f, 3f).dp.toPx()
            drawCircle(color = pedestalBg, radius = r - ringStroke / 2f, center = c)
            if (showAccentGlow) {
                drawCircle(
                    brush = Brush.radialGradient(
                        listOf(ring.copy(alpha = if (dark) 0.30f else 0.18f), Color.Transparent),
                        center = c,
                        radius = r,
                    ),
                    radius = r,
                    center = c,
                )
            }
            drawCircle(
                color = ring,
                radius = r - ringStroke / 2f,
                center = c,
                style = Stroke(width = ringStroke),
            )
        }
        Image(
            painter = painterResource(id = R.drawable.prod_nest_guard),
            contentDescription = null,
            contentScale = ContentScale.Fit,
            colorFilter = mutedFilter,
            modifier = Modifier
                .fillMaxSize()
                .padding(size * 0.09f)
                .alpha(if (isOffline) 0.45f else 1f),
        )
    }
}

@Composable
fun NestEmptyState(
    icon: ImageVector,
    title: String,
    message: String,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier.fillMaxWidth().padding(horizontal = 32.dp, vertical = 40.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(
            modifier = Modifier
                .size(64.dp)
                .clip(CircleShape)
                .background(MaterialTheme.colorScheme.surfaceContainer),
            contentAlignment = Alignment.Center,
        ) {
            Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(28.dp))
        }
        Spacer(Modifier.height(16.dp))
        Text(title, style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold), textAlign = TextAlign.Center)
        Spacer(Modifier.height(4.dp))
        Text(
            message,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
    }
}

// ───────────────────────── emergency ─────────────────────────

/** Panic lives one tap away, never as a permanent red box on Home. */
@Composable
fun EmergencyPanicModalSheet(
    isAlarming: Boolean,
    contacts: List<EmergencyContact>,
    commandBusy: Boolean,
    onTriggerPanic: () -> Unit,
    onEndPanic: () -> Unit,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    NestBottomSheet(
        onDismiss = onDismiss,
        title = if (isAlarming) "Alarm is sounding" else "Emergency",
        subtitle = if (isAlarming) {
            "Your Nest Guard is making noise right now."
        } else {
            "Press and hold to sound the alarm on your Nest Guard."
        },
    ) {
        if (isAlarming) {
            NestPrimaryButton(
                text = "Stop the alarm",
                onClick = onEndPanic,
                loading = commandBusy,
                color = NestCrimson,
            )
        } else {
            HoldActionButton(
                label = "Hold to sound alarm",
                holdingLabel = "Keep holding…",
                icon = Icons.Rounded.Warning,
                enabled = !commandBusy,
                containerColor = NestCrimson,
                fillColor = Color(0xFF8E1C14),
                contentColor = Color.White,
                onHoldComplete = {
                    onTriggerPanic()
                    onDismiss()
                },
            )
        }
        if (contacts.isNotEmpty()) {
            Spacer(Modifier.height(20.dp))
            Text(
                "Call someone",
                style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(6.dp))
            NestGroupCard(containerColor = MaterialTheme.colorScheme.surfaceContainerLow) {
                contacts.forEachIndexed { i, c ->
                    if (i > 0) NestInsetDivider(startInset = 70.dp)
                    NestListRow(
                        title = c.name,
                        subtitle = c.phone,
                        leading = { NestAvatar(name = c.name, size = 40.dp) },
                        showChevron = false,
                        trailing = {
                            Icon(Icons.Rounded.Call, contentDescription = "Call ${c.name}", tint = NestHome)
                        },
                        onClick = {
                            try {
                                context.startActivity(
                                    Intent(Intent.ACTION_DIAL, Uri.parse("tel:${c.phone}"))
                                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                                )
                            } catch (_: Exception) {
                            }
                        },
                    )
                }
            }
        }
    }
}
