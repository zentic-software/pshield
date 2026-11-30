// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

/**
 * The pshield mark: a command prompt, the tool pshield runs, inside a crest shield. Drawn on a 24-unit grid with a
 * round-capped 1.7 stroke, the same grid and weight as the Tabler icons around it. The shield's top rises to a low
 * peak and its sides meet in a point, so the drawing spans x 4-20 and y 4-21 and MARK_VIEWBOX_TIGHT crops it.
 * public/favicon.svg carries a copy of these shapes, because a static file cannot import them.
 */
export const MARK_SHIELD = 'M4 5.6L12 4L20 5.6V10.6C20 15.4 16.6 18.8 12 21C7.4 18.8 4 15.4 4 10.6Z';
/** The prompt: a chevron and a cursor underscore, optically centred in the shield. */
export const MARK_PROMPT = 'M9.2 8.6L11.9 11L9.2 13.4M13.2 13.6H15.2';
export const MARK_STROKE = 1.7;

/** The 24-unit grid, for the mark beside other icons. */
export const MARK_VIEWBOX = '0 0 24 24';

/** A square crop to the drawing and its stroke, for the mark on its own (favicon, link preview). */
export const MARK_VIEWBOX_TIGHT = '2.65 3.15 18.7 18.7';
