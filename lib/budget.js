'use strict';
/**
 * Daily outbound-traffic budget.
 *
 * Render's free workspace includes only a small monthly outbound allowance and, with no card on
 * file, switches the whole service off for the rest of the month when it runs out. This keeps a
 * running total of the bytes THIS server sends (chat packets + HTTP responses) per UTC day and
 * exposes three levels so the app can degrade step by step instead of dying:
 *
 *   ok    normal
 *   high  >= 75 % of today's budget: heavy things (files served from disk, voice notes) switch off
 *   full  >= 100 %: chat pauses until the day rolls over (00:00 UTC)
 *
 * The count lives in memory (it restarts from zero when the server restarts), which is plenty
 * for a daily guard. dailyBytes = 0 disables the guard.
 */
function createBudget({ dailyBytes = 0, now = () => Date.now(), onLevel = () => {}, onNewDay = () => {} } = {}) {
  const HIGH = 0.75;
  const DAY  = 86400000;
  const dayOf = (t) => Math.floor(t / DAY);
  let day = dayOf(now());
  let used = 0;
  let lastLevel = 'ok';

  const levelOf = (n) => (!dailyBytes ? 'ok' : n >= dailyBytes ? 'full' : n >= dailyBytes * HIGH ? 'high' : 'ok');

  function roll() {
    const d = dayOf(now());
    if (d === day) return;
    onNewDay({ day, usedBytes: used, limitBytes: dailyBytes });
    day = d;
    used = 0;
    if (lastLevel !== 'ok') { lastLevel = 'ok'; onLevel('ok', 0); }
  }

  return {
    /** Add bytes that were just sent. */
    charge(bytes) {
      if (!(bytes > 0)) return;
      roll();
      used += bytes;
      const lvl = levelOf(used);
      if (lvl !== lastLevel) { lastLevel = lvl; onLevel(lvl, used); }
    },
    level() { roll(); return levelOf(used); },
    /** Bytes left today (Infinity when the guard is off). */
    remaining() { roll(); return dailyBytes ? Math.max(0, dailyBytes - used) : Infinity; },
    snapshot() {
      roll();
      return { level: levelOf(used), usedBytes: used, limitBytes: dailyBytes, resetsInMs: (day + 1) * DAY - now() };
    },
  };
}

/** Express/http middleware: counts every byte written to every HTTP response, as it is written. */
function meterResponses(budget) {
  const size = (c) => (c == null || typeof c === 'function' ? 0
    : typeof c === 'string' ? Buffer.byteLength(c) : (c.byteLength || c.length || 0));
  return function (req, res, next) {
    const write = res.write;
    const end   = res.end;
    res.write = function (chunk, ...rest) { budget.charge(size(chunk)); return write.call(this, chunk, ...rest); };
    res.end   = function (chunk, ...rest) { budget.charge(size(chunk)); return end.call(this, chunk, ...rest); };
    next();
  };
}

module.exports = { createBudget, meterResponses };
