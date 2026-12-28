package org.kysecurity.vault.app.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.kysecurity.vault.app.R

/** The Krotri colours, in light or dark. */
@Immutable
class Palette(
    background: Long, surface: Long, accent: Long, onAccent: Long, danger: Long, warning: Long, success: Long,
    dangerSoft: Long, warningSoft: Long, successSoft: Long, val isDark: Boolean,
) {
    val background = Color(0xFF000000 or background)
    val surface = Color(0xFF000000 or surface)
    val accent = Color(0xFF000000 or accent)
    val onAccent = Color(0xFF000000 or onAccent)
    val danger = Color(0xFF000000 or danger)
    val warning = Color(0xFF000000 or warning)
    val success = Color(0xFF000000 or success)
    val dangerSoft = Color(0xFF000000 or dangerSoft)
    val warningSoft = Color(0xFF000000 or warningSoft)
    val successSoft = Color(0xFF000000 or successSoft)
    val text = if (isDark) Color(0xFFECEDF2) else Color(0xFF1B1C1F)
    val secondary = if (isDark) Color(0xFFBDC1CC) else Color(0xFF555965)
    val line = text.copy(alpha = 0.12f).compositeOver(this.surface)
    val accentSoft = this.accent.copy(alpha = 0.16f).compositeOver(this.surface)
}

enum class Appearance(val id: String, val title: String) {
    SYSTEM("system", "System"), LIGHT("light", "Light"), DARK("dark", "Dark");

    companion object { fun of(id: String) = entries.firstOrNull { it.id == id } ?: SYSTEM }
}

enum class ThemePair(val id: String, val title: String, val light: Palette, val dark: Palette) {
    HEATHER("heather-pair", "Heather",
        light(0xF3F4F7, 0xFFFFFF, 0x5B4482, 0xF5E3EA, 0xEFECE0, 0xE5EEE8),
        dark(0x1E212B, 0x282C38, 0xBAA6E3, 0x1E212B, 0x423847, 0x42403D, 0x334346)),
    MATTER("matter-pair", "Matter",
        light(0xF5EFE5, 0xFFF8EE, 0x805A39, 0xF5DDDB, 0xEFE6D1, 0xE5E8D9),
        dark(0x1D1B19, 0x292725, 0xC29A72, 0x24170F, 0x433336, 0x433C2C, 0x343F35)),
    KEYSTONE("keystone-pair", "Keystone",
        light(0xF4F4F9, 0xFFFFFF, 0x4C42B3, 0xF5E3EA, 0xEFECE0, 0xE5EEE8),
        dark(0x13141F, 0x1C1E2E, 0xA59EFF, 0x13141F, 0x372C3E, 0x373434, 0x29373D)),
    FOREST("forest-pair", "Forest",
        light(0xF3F6EF, 0xFCFDF9, 0x4B6B37, 0xF2E1E4, 0xECEADB, 0xDEECEA, success = 0x00737A),
        dark(0x142018, 0x1F2F24, 0x8FAA74, 0x12200F, 0x3A3B35, 0x3A432B, 0x284439, success = 0x6EE0D0)),
    DAMSON("damson-pair", "Damson",
        light(0xF5F4F6, 0xFFFFFF, 0x882C5B, 0xF7E5E3, 0xEFECE0, 0xE5EEE8, danger = 0xBD2315),
        dark(0x1D1D26, 0x272733, 0xE391C2, 0x1D1D26, 0x41343B, 0x413C38, 0x323F42, danger = 0xFF9173)),
    NORD("nord-pair", "Nord",
        light(0xECEFF4, 0xFFFFFF, 0x4A6A94, 0xF5E3EA, 0xEFECE0, 0xE5EEE8),
        dark(0x2E3440, 0x3B4252, 0x88C0D0, 0x0D0F14, 0x505260, 0x535353, 0x4A545D, danger = 0xECC4C8, success = 0xBCD4AA));

    companion object { fun of(id: String) = entries.firstOrNull { it.id == id } ?: HEATHER }
}

private fun light(
    background: Long, surface: Long, accent: Long, dangerSoft: Long, warningSoft: Long, successSoft: Long,
    danger: Long = 0xA8174E, success: Long = 0x267442,
) = Palette(background, surface, accent, 0xFFFFFF, danger, 0x7A5F00, success, dangerSoft, warningSoft, successSoft, false)

private fun dark(
    background: Long, surface: Long, accent: Long, onAccent: Long, dangerSoft: Long, warningSoft: Long, successSoft: Long,
    danger: Long = 0xFF8FB1, success: Long = 0x86EFAC,
) = Palette(background, surface, accent, onAccent, danger, 0xFFD25E, success, dangerSoft, warningSoft, successSoft, true)

val LocalPalette = staticCompositionLocalOf { ThemePair.HEATHER.light }

private val spaceGrotesk = FontFamily(
    Font(R.font.space_grotesk_regular, FontWeight.Normal), Font(R.font.space_grotesk_medium, FontWeight.Medium),
    Font(R.font.space_grotesk_semibold, FontWeight.SemiBold), Font(R.font.space_grotesk_bold, FontWeight.Bold),
)

private val typography = Typography().run {
    fun TextStyle.own(weight: FontWeight? = null) = copy(fontFamily = spaceGrotesk, fontWeight = weight ?: fontWeight)
    Typography(
        displayLarge.own(), displayMedium.own(), displaySmall.own(), headlineLarge.own(FontWeight.Bold),
        headlineMedium.own(FontWeight.Bold), headlineSmall.own(FontWeight.Bold), titleLarge.own(FontWeight.SemiBold),
        titleMedium.own(FontWeight.SemiBold), titleSmall.own(FontWeight.SemiBold), bodyLarge.own(), bodyMedium.own(),
        bodySmall.own(), labelLarge.own(FontWeight.SemiBold), labelMedium.own(), labelSmall.own(),
    )
}

private val shapes = Shapes(
    RoundedCornerShape(8.dp), RoundedCornerShape(12.dp), RoundedCornerShape(16.dp), RoundedCornerShape(20.dp), RoundedCornerShape(28.dp),
)

private val Palette.scheme: ColorScheme get() = (if (isDark) darkColorScheme() else lightColorScheme()).copy(
    primary = accent, onPrimary = onAccent, primaryContainer = accentSoft, onPrimaryContainer = text,
    inversePrimary = accent, secondary = accent, onSecondary = onAccent, secondaryContainer = accentSoft,
    onSecondaryContainer = text, tertiary = accent, onTertiary = onAccent, tertiaryContainer = accentSoft,
    onTertiaryContainer = text, background = background, onBackground = text, surface = background, onSurface = text,
    surfaceVariant = surface, onSurfaceVariant = secondary, surfaceTint = accent, inverseSurface = text,
    inverseOnSurface = background, error = danger, onError = if (isDark) background else surface,
    errorContainer = dangerSoft, onErrorContainer = text, outline = secondary, outlineVariant = line,
    surfaceBright = surface, surfaceDim = background, surfaceContainerLowest = surface, surfaceContainerLow = surface,
    surfaceContainer = surface, surfaceContainerHigh = surface, surfaceContainerHighest = surface,
)

@Composable
fun VaultTheme(pair: ThemePair, appearance: Appearance, content: @Composable () -> Unit) {
    val isDark = when (appearance) {
        Appearance.SYSTEM -> isSystemInDarkTheme()
        Appearance.LIGHT -> false
        Appearance.DARK -> true
    }
    val palette = if (isDark) pair.dark else pair.light
    CompositionLocalProvider(LocalPalette provides palette) {
        MaterialTheme(palette.scheme, shapes = shapes, typography = typography, content = content)
    }
}
