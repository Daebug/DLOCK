import { qrPath, QrMatrix } from "./sync";

/** White border around the QR, in squares (QR readers need it). */
const QUIET_ZONE = 4;

interface QrImageProps {
  qr: QrMatrix;
  label: string;
}

/** A QR code drawn from its squares (black on white, also in dark mode). */
export function QrImage({ qr, label }: QrImageProps) {
  return (
    <svg
      className="pairing-qr"
      viewBox={`${-QUIET_ZONE} ${-QUIET_ZONE} ${qr.size + 2 * QUIET_ZONE} ${qr.size + 2 * QUIET_ZONE}`}
      shapeRendering="crispEdges"
      role="img"
      aria-label={label}
    >
      <rect x={-QUIET_ZONE} y={-QUIET_ZONE} width="100%" height="100%" fill="#ffffff" />
      <path d={qrPath(qr)} fill="#000000" />
    </svg>
  );
}
