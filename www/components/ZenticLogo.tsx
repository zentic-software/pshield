// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import { Anchor } from '@mantine/core';

/**
 * The Zentic Software wordmark, rebuilt from zentic_logo.svg on zenticsoftware.com.
 *
 * The original sets "zentic" as live text with no fill, so it renders black
 * whatever the surface. Here the word uses `currentColor` and follows the
 * surrounding text colour, while the cube keeps the brand orange. Geometry is
 * the original's (a 1600x340 canvas), cropped to the drawn area.
 *
 * "zentic" is outlined to a path rather than set as live <text>. As text its
 * width depended on which font the browser actually used, and the word's ink
 * ends 10 units short of the viewBox edge — any fallback even slightly wider
 * than Frank Ruhl Libre (e.g. under a browser's fingerprinting resistance,
 * which restricts local fonts) was clipped mid-word. A path renders the same
 * everywhere and needs no font download.
 */

export const ZENTIC_URL = 'https://zenticsoftware.com';
export const ZENTIC_NAME = 'Zentic Software Inc.';

const ORANGE = '#ff6d2c';

/** viewBox top and height, and where the text baseline falls inside it. */
const VIEW_Y = 46;
const VIEW_H = 280;
const TEXT_BASELINE = 291.8;

/** Fraction of the logo's height that sits below the "zentic" baseline. */
const BELOW_BASELINE = (VIEW_Y + VIEW_H - TEXT_BASELINE) / VIEW_H;

/**
 * "zentic" in Frank Ruhl Libre 400 (OFL), font-size 360.45, starting at x=452.7
 * on the TEXT_BASELINE above, with the font's own n–t kern applied — i.e. the
 * exact glyphs the old <text> element drew. Generated with fontTools from the
 * Google Fonts FrankRuhlLibre[wght].ttf, rounded to 0.1 unit.
 */
const ZENTIC_WORD_PATH =
  'M466.4 291.8V281L570.6 134.3H534.9Q516.9 134.3 507.5 137.9Q498.1 141.5 494.2 150Q490.2 158.4 487.3 173.9H477.6L479.4 123.1H604.1V133.9L500.3 280.3H546.8Q565.5 280.3 576 276.7Q586.4 273.1 591.8 263.9Q597.2 254.7 600.1 238.5H609.9L605.9 291.8ZM714.7 295.8Q675.5 295.8 656.9 272.9Q638.3 250 638.3 209.3Q638.3 181.1 646.8 161Q655.3 140.8 672.4 130Q689.5 119.1 715.1 119.1Q737.8 119.1 751.9 126.9Q765.9 134.6 773.5 147.4Q781.1 160.2 783.8 175.4Q786.5 190.5 786.5 205.7V208.9H665.4L665.7 197.4H753Q753 175.7 749.5 160.8Q746.1 145.8 738 138.1Q729.9 130.3 715.5 130.3Q700.3 130.3 690.8 138.6Q681.2 146.9 676.7 162.9Q672.2 179 671.9 202.4Q671.9 217.9 673.8 232Q675.8 246 681.4 257.2Q687 268.4 697.3 274.9Q707.5 281.3 724.1 281.3Q739.6 281.3 749.7 275.8Q759.8 270.2 765.9 261.2Q772.1 252.2 775.3 242.8L785 247.1Q781.1 259.4 773.3 270.5Q765.6 281.7 751.7 288.7Q737.8 295.8 714.7 295.8ZM923.8 291.8V281.3Q934.6 281.3 939.7 280.3Q944.7 279.2 946.2 275.2Q947.6 271.3 947.6 262.6V175Q947.6 164.2 944.4 155.5Q941.1 146.9 933.7 141.7Q926.3 136.4 914.1 136.4Q897.5 136.4 887 145.5Q876.6 154.5 868.3 166.4V150.9Q876.9 140.1 886 133Q895 126 905.6 122.6Q916.2 119.1 929.2 119.1Q953.7 119.1 965.8 132.1Q977.9 145.1 977.9 171V261.9Q977.9 270.2 979.3 274.3Q980.8 278.5 986 279.9Q991.2 281.3 1002.7 281.3V291.8ZM816 291.8V281.3Q827.9 281.3 833 279.9Q838 278.5 839.3 274.3Q840.5 270.2 840.5 261.9V154.5Q840.5 145.1 838.4 142Q836.2 139 830.1 139H817.8V128.2L860.4 120.9H870.1V147.6H871.2V262.6Q871.2 271.3 872.6 275.2Q874.1 279.2 879.3 280.3Q884.5 281.3 895 281.3V291.8ZM1077 295.8Q1068.7 295.8 1060.4 292.7Q1052.1 289.6 1046.9 281.3Q1041.7 273.1 1041.7 257.9V134.6H1015.4V123.8Q1028.7 122.4 1038.1 115Q1047.4 107.6 1053.2 95.5Q1059 83.5 1061.5 68.3H1072V123.1H1112V134.6H1072V252.5Q1072 268 1076.8 274Q1081.7 279.9 1090.3 279.9Q1096.5 279.9 1102.6 276.8Q1108.7 273.8 1112.3 271.3L1116.3 279.9Q1112 283.1 1106.4 286.9Q1100.8 290.7 1093.8 293.2Q1086.7 295.8 1077 295.8ZM1132.9 291.8V281.3Q1144.4 281.3 1149.6 279.9Q1154.9 278.5 1156.1 274.3Q1157.4 270.2 1157.4 261.9V154.5Q1157.4 145.1 1155.2 142Q1153.1 139 1146.9 139H1134.3V128.2L1178.3 120.9H1188V261.9Q1188 270.5 1189.5 274.7Q1190.9 278.8 1196.1 280.1Q1201.4 281.3 1212.9 281.3V291.8ZM1171.8 89.2Q1162.8 89.2 1157.4 83.5Q1152 77.7 1152 69.8Q1152 61.1 1157.4 55.3Q1162.8 49.6 1171.8 49.6Q1177.9 49.6 1182.4 52.3Q1186.9 55 1189.3 59.5Q1191.6 64 1191.6 69.8Q1191.6 77.7 1186 83.5Q1180.4 89.2 1171.8 89.2ZM1322.5 295.8Q1297.2 295.8 1279.8 285Q1262.3 274.1 1253.4 254.7Q1244.6 235.2 1244.6 208.9Q1244.6 189.8 1249.5 173.4Q1254.3 157 1264.1 144.9Q1273.8 132.8 1289.3 126Q1304.8 119.1 1325.7 119.1Q1343 119.1 1356.5 123.8Q1370 128.5 1378 137.2Q1385.9 145.8 1385.9 158.4Q1385.9 167.4 1381.2 173Q1376.5 178.6 1367.2 178.6Q1358.2 178.6 1353.5 173.6Q1348.8 168.5 1348.8 161Q1348.8 155.2 1350.8 151.9Q1352.7 148.7 1354.7 146.5Q1356.7 144.4 1356.7 141.5Q1356.7 136.4 1349.3 133.4Q1341.9 130.3 1330.4 130.3Q1315.3 130.3 1303.5 137Q1291.8 143.7 1285.2 159.9Q1278.5 176.1 1278.5 204.9Q1278.5 232.3 1284.8 249.3Q1291.1 266.2 1302.8 273.8Q1314.5 281.3 1330.4 281.3Q1346.6 281.3 1356.5 275.6Q1366.4 269.8 1371.8 262.1Q1377.3 254.3 1379.4 249.3L1388.1 254.3Q1386.6 259 1382.7 265.8Q1378.7 272.7 1371.3 279.5Q1363.9 286.4 1352 291.1Q1340.1 295.8 1322.5 295.8Z';

export function ZenticLogo({ height = 20 }: { height?: number }) {
  return (
    <svg
      viewBox={`38 ${VIEW_Y} 1360 ${VIEW_H}`}
      height={height}
      width={(height * 1360) / VIEW_H}
      role="img"
      aria-label={ZENTIC_NAME}
      style={{ display: 'block', flexShrink: 0 }}
    >
      <g stroke={ORANGE} strokeWidth={12.5} strokeLinecap="round" strokeLinejoin="round">
        <polygon
          points="157.05,60.32 267.62,124.16 267.62,251.84 157.05,315.68 46.48,251.84 46.48,124.16"
          fill="none"
        />
        <polygon points="157.05,315.68 157.05,188.0 267.62,124.16 267.62,251.84" fill={ORANGE} />
      </g>
      <path d={ZENTIC_WORD_PATH} fill="currentColor" />
    </svg>
  );
}

/** "Developed by" plus the wordmark, linked to zenticsoftware.com. Used in the footer. */
export function ZenticByline({ height = 20, fz = 14 }: { height?: number; fz?: number }) {
  return (
    <Anchor
      href={ZENTIC_URL}
      target="_blank"
      rel="noopener"
      c="dimmed"
      fz={fz}
      underline="never"
      style={{ display: 'inline-flex', alignItems: 'baseline', gap: 8 }}
    >
      Developed by
      {/* Baseline, not centre: the cube and the ascenders make the logo's box
          top-heavy, so centring it floats "zentic" above the text beside it. The
          SVG has no baseline of its own, so flexbox puts its bottom edge on the
          text baseline. Nudging it down by the part below "zentic"'s baseline
          puts the two baselines together. */}
      <span style={{ color: 'var(--mantine-color-text)', position: 'relative', top: height * BELOW_BASELINE }}>
        <ZenticLogo height={height} />
      </span>
    </Anchor>
  );
}
