// SPDX-License-Identifier: AGPL-3.0-only
// WebAuthn's timeout is a hint. The card owns both the pending operation
// and the entire test, including time spent away in a password manager.
function rehearsalDeadlines(signal, expireTest, expireStep) {
  let test;
  let website;
  let step;
  let timer;
  signal.addEventListener("abort", () => clearTimeout(timer), {once:true});

  function after(ms) {
    return {wall:Date.now() + ms, monotonic:performance.now() + ms};
  }

  function remaining(limit) {
    return Math.min(limit.wall - Date.now(), limit.monotonic - performance.now());
  }

  function testRemaining() {
    return website ? Math.min(remaining(test), remaining(website)) : remaining(test);
  }

  // A browser can suspend timers, then deliver a result before a queued
  // timeout. Check the clocks at every handoff, including the final one.
  function current() {
    if (signal.aborted) return false;
    if (testRemaining() <= 0) expireTest();
    else if (step && remaining(step) <= 0) expireStep();
    return !signal.aborted;
  }

  function schedule() {
    clearTimeout(timer);
    if (!current()) return;
    const delay = step ? Math.min(remaining(step), testRemaining()) : testRemaining();
    timer = setTimeout(schedule, Math.ceil(delay));
  }

  function beginStep() {
    test ??= after(testDuration);
    step = after(60_000);
    schedule();
  }

  function limitToWebsite(until) {
    website = {wall:until, monotonic:performance.now() + (until - Date.now())};
    schedule();
  }

  function discardRejectedKey() {
    website = undefined;
    schedule();
  }

  function endStep() {
    step = undefined;
    schedule();
  }

  return {beginStep, limitToWebsite, discardRejectedKey, current, endStep};
}
