export const TONE_PATTERNS = {
  chime: [
    [880, 0, 0.18],
    [1320, 0.16, 0.34],
  ],
  beep: [
    [820, 0, 0.12],
    [820, 0.2, 0.12],
    [820, 0.4, 0.12],
  ],
  soft: [[660, 0, 0.5]],
};
export let audioContext = null;
export function getAudioContext() {
  try {
    if (!audioContext) {
      const t = window as typeof window & {
        webkitAudioContext?: typeof AudioContext;
      };
      const A = t.AudioContext || t.webkitAudioContext;
      if (A) {
        audioContext = new A();
      }
    }
    if (audioContext && audioContext.state === "suspended") {
      audioContext.resume();
    }
  } catch {}
  return audioContext;
}
export function primeAudio() {
  ["pointerdown", "keydown"].forEach((t) =>
    document.addEventListener(t, getAudioContext, {
      once: true,
      passive: true,
    }),
  );
}
export function playTone(t, A) {
  const e = getAudioContext();
  if (!e) {
    return;
  }
  const r = Math.max(0, Math.min(1, A / 100)) * 0.5;
  if (r) {
    TONE_PATTERNS[t].forEach((n) => {
      const i = e.createOscillator();
      const a = e.createGain();
      const s = e.currentTime + n[1];
      i.type = t === "beep" ? "square" : "sine";
      i.frequency.value = n[0];
      a.gain.setValueAtTime(0.0001, s);
      a.gain.exponentialRampToValueAtTime(
        r * (t === "beep" ? 0.4 : 1),
        s + 0.02,
      );
      a.gain.exponentialRampToValueAtTime(0.0001, s + n[2]);
      i.connect(a);
      a.connect(e.destination);
      i.start(s);
      i.stop(s + n[2] + 0.05);
    });
  }
}
