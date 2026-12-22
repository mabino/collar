// A host may announce a share before capture starts. A WebCodecs support
// check also cannot guarantee that the first video frame will render.
// Only a visible drawer may request a retry. Never poll a silent host.
export function watchFirstFrame({ watching, retryJpeg, timedOut }) {
  let timer = setTimeout(() => {
    if (!watching()) return;
    timer = setTimeout(() => {
      if (watching()) timedOut();
    }, 4000);
    retryJpeg();
  }, 4000);
  return () => clearTimeout(timer);
}
