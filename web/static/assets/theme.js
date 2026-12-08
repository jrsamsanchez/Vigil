// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0
// Applies the saved light or dark choice before the page paints, as
// Signalith does. Without a saved choice the page follows the system.
'use strict';
try {
  const t = localStorage.getItem('vigil.theme');
  if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t;
} catch (_) { /* storage may be blocked */ }
