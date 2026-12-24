import './login-companion.js';

const avatar = document.querySelector('login-companion[character="wizard"]');
const form = avatar?.closest('form');
let pending = false;
let releasing = false;
let timer;
// The form leaves after the staff strike, at this animation time in seconds.
const STRIKE_END = 1.4;
// The longest time in ms that the animation may hold the form. On a machine
// without a graphics card the animation runs slowly and is cut off.
const HOLD_LIMIT = 1500;
// How long before the limit a slow animation is cut off. A frame that is being
// drawn delays the timer and then the request, each by the time it takes.
const FRAME_RESERVE = 400;

form?.addEventListener('submit', event => {
  if (releasing || event.defaultPrevented) return;
  if (pending) {
    event.preventDefault();
    return;
  }
  // Reduced motion and failed WebGL keep the ordinary immediate form POST.
  if (matchMedia('(prefers-reduced-motion: reduce)').matches || avatar.dataset.renderer !== 'webgl') return;
  // Counted from the submit: performAction already draws a frame.
  const deadline = performance.now() + HOLD_LIMIT;
  if (!avatar.performAction()) return;
  event.preventDefault();
  pending = true;
  const submitter = event.submitter;
  form.setAttribute('aria-busy', 'true');
  const strikeFits = () => {
    const left = deadline - performance.now();
    const missing = (STRIKE_END - avatar.actionElapsed) * 1000;
    return missing > 0 && left > 0 && (left > FRAME_RESERVE || missing <= left);
  };
  // A stalled, hidden or failed renderer must never block authentication.
  const wait = () => setTimeout(release, Math.max(0, Math.min(50, deadline - performance.now())));
  const release = () => {
    if (avatar.isConnected && avatar.dataset.renderer === 'webgl' &&
        !document.hidden && !avatar.paused &&
        !matchMedia('(prefers-reduced-motion: reduce)').matches &&
        strikeFits()) {
      timer = wait();
      return;
    }
    pending = false;
    releasing = true;
    form.removeAttribute('aria-busy');
    try {
      if (submitter?.form === form) form.requestSubmit(submitter);
      else form.requestSubmit();
    } finally {
      releasing = false;
    }
  };
  timer = wait();
});

window.addEventListener('pagehide', () => clearTimeout(timer));
window.addEventListener('pageshow', () => {
  pending = false;
  releasing = false;
  form?.removeAttribute('aria-busy');
});
