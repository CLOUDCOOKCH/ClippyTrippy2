// Minimal placeholder for QR generation to avoid leaking secrets to remote services.
// generateQR(canvas, text): returns false if not implemented.
window.generateQR = function generateQR(canvas, text) {
  // Non-trivial to implement fully without dependencies; avoid leaking to third-parties.
  // We choose security over convenience. Return false to indicate not available.
  console.warn("QR generation is disabled to avoid leaking secrets to remote services.");
  if (canvas) {
    canvas.width = 0; canvas.height = 0; canvas.style.display = 'none';
  }
  return false;
};

