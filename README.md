ActiMates Overscan Video Steganography

  This recreation of old technology was created by Deathlycoffee Studios.

Hide and extract text messages or binary files inside digital video using the 1997 Microsoft ActiMates horizontal-overscan VHS barcode architecture—rebuilt for modern codecs with multi-frame soft-decision error recovery, authenticated encryption, and a camouflaged Stealth mode.

Historical Background (1997–2000)

In 1997, Microsoft engineers (see U.S. Patents US6742188B1, US6281939B1, and US7477320B2) needed a reliable way for VHS tapes and PBS broadcasts to transmit real-time motor choreography and Linear Predictive Coding (LPC) speech data to interactive plush dolls (Barney, Arthur, D.W., and Teletubbies).

Consumer VCRs degraded high-frequency signals hidden in the Vertical Blanking Interval (VBI / Line 21 Closed Captioning). To overcome VHS tape jitter and bandwidth limits, Microsoft concatenated digital packets directly onto the left horizontal overscan edge of active video scanlines:

On 1990s CRT televisions, the physical plastic bezel cropped out this leftmost 16-pixel flickering black-and-white vertical barcode.

The ActiMates TV Pack connected to the VCR's composite video-out jack, locked onto horizontal sync pulses, sliced the overscan luminance transitions with an analog comparator, verified packet checksums, and broadcast RF commands to the doll in real time.

Because modern digital displays show the entire uncropped frame (you can still spot the flickering barcode on older DVD transfers of Arthur), actimates_stego.py implements both the authentic 1997 visible barcode and a modern color-adaptive stealth modulation layer designed to survive lossy YUV420p MP4 compression.

Key Features

Dual Physical-Layer Modulation Modes:

classic Mode (Authentic 1997 VHS Barcode): Renders broadcast-safe high-contrast horizontal bars (IRE Low = 20, IRE High = 235) with a 2-pixel dark guard band along the left edge of the frame.

stealth Mode (Color-Adaptive Differential Overscan): Samples the natural (B, G, R) edge color of every scanline cell and shifts two 8-pixel sub-columns differentially by $\pm \Delta$ luminance—preventing YUV420p chroma bleed while camouflaging the barcode into the video's margin.

Two-Tier Error Recovery: Combines per-packet CRC-16-CCITT validation with SNR-weighted multi-frame soft-decision combining, allowing corrupted frames to be reconstructed mathematically across repeated packets.

Historical Character Genus Addressing: Supports the original 4-bit character routing codes (barney, arthur, dw, teletubbies, plus stego).

Compression & Authenticated Encryption: Automatically applies zlib payload compression when beneficial, with optional password-based encryption (PBKDF2-HMAC-SHA256 key derivation, SHA-256-CTR stream cipher, and 128-bit HMAC authentication).

Zero-Asset Self-Test Suite: Includes a built-in $720 \times 480$ NTSC synthetic test-video generator (demo subcommand) to test encoding and decoding right out of the box.

Protocol & Packet Architecture

Each video frame carries a 120-bit (15-byte) vertical packet along its left edge. Across a frame of height $H$, each bit occupies $\lfloor H / 120 \rfloor$ active scanlines (e.g., $4$ scanlines/bit at $480\text{p}$, $6$ at $720\text{p}$, and $9$ at $1080\text{p}$):

+--------+---------------+-------+---------+-----------------+-----------+
| Byte 0 |    Byte 1     | Byte2 | Byte3-4 |   Bytes 5-12    | Byte13-14 |
+--------+---------------+-------+---------+-----------------+-----------+
|  0xAA  | Magic | Genus | Flags | SeqNum  |  8-Byte Payload |  CRC-16   |
| (Sync) | (0xA) | (4b)  | & Len | (uint16)|      Slice      |  (CCITT)  |
+--------+---------------+-------+---------+-----------------+-----------+

Sync Preamble (0xAA = 10101010): Alternating clock bars at the top of every frame dynamically calibrate the decoder's 1 and 0 comparator thresholds and measure frame Signal-to-Noise Ratio (SNR).

Protocol Magic (0xA) & Genus ID (4 bits): Verifies the ActiMates framing signature and tags the target character ID (0x1 Barney, 0x2 Arthur, 0x3 D.W., 0x4 Teletubbies, 0xF Stego Covert).

Flags & Length (1 byte): Marks Start-of-Stream, End-of-Stream, zlib compression, encryption status, and valid payload byte count ($0\text{--}8$).

Sequence Number (uint16): Orders slices up to $65,535$ packets ($\sim 524\text{ KB}$ raw envelope capacity) and groups repeated frames for soft-decision combining.

CRC-16-CCITT (0x1021): Validates bit-exact packet integrity on every frame.

Installation

Prerequisites

Python 3.8+

opencv-python and numpy

(Optional) ffmpeg on your system PATH if you want to preserve original audio tracks with --keep-audio.

Setup

# Clone the repository
git clone https://github.com/your-username/actimates-stego.git
cd actimates-stego

# Create and activate a virtual environment (optional but recommended)
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS / Linux:
source .venv/bin/activate

# Install dependencies
pip install opencv-python numpy

(Note: On headless Linux servers without GUI libraries, install opencv-python-headless instead of opencv-python.)

Quick Start

1. Run the Built-In NTSC Demo

Generate a synthetic $720 \times 480$ NTSC video and run an automated encode/decode verification pass in both classic and encrypted stealth modes:

python actimates_stego.py demo

This creates three files in your working directory:

demo_source_ntsc.mp4 — Clean $720 \times 480$ @ $29.97\text{ fps}$ synthetic video

demo_actimates_classic.mp4 — Encoded with the visible 1997 VHS left-edge barcode

demo_actimates_stealth.mp4 — Encoded with camouflaged, password-encrypted stealth modulation

2. Hide a Custom Text Message (encode)

Stealth Mode (Camouflaged + Password-Encrypted):

python actimates_stego.py encode \
  -i input.mp4 \
  -o output_stealth.mp4 \
  -m "Meet at the library at 19:00" \
  --mode stealth \
  --genus stego \
  -p "my-secret-passphrase" \
  --keep-audio

Classic Mode (1997 Visible Left-Edge VHS Barcode):

python actimates_stego.py encode \
  -i input.mp4 \
  -o output_classic.mp4 \
  -m "Super-dee-duper! Hello from 1997!" \
  --mode classic \
  --genus barney

Hide an Entire File Instead of Text:

python actimates_stego.py encode \
  -i input.mp4 \
  -o output_file.mp4 \
  -f secret_notes.txt \
  --mode stealth \
  -p "my-secret-passphrase"

3. Extract a Hidden Message (decode)

The decoder automatically detects whether a video was modulated using classic or stealth mode:

# Decode and print UTF-8 message to terminal
python actimates_stego.py decode -i output_stealth.mp4 -p "my-secret-passphrase"

# Decode and save binary/file payload directly to disk
python actimates_stego.py decode -i output_file.mp4 -p "my-secret-passphrase" -o recovered_notes.txt

4. Check Video Byte Capacity (capacity)

Inspect a video's resolution, scanline cell height, data rate, and maximum payload capacity before encoding:

python actimates_stego.py capacity -i input.mp4 --repeat-frames 3

CLI Reference

encode Options

Flag

Default

Description

-i, --input

(Required)

Path to source background video (.mp4, .mov, .mkv, .avi, .webm).

-o, --output

(Required)

Output video path (.mp4 or .avi).

-m, --message

—

UTF-8 text string to embed (mutually exclusive with -f).

-f, --file

—

Path to a text or binary file to embed (mutually exclusive with -m).

--mode

classic

Modulation layer: classic (1997 VHS bars) or stealth (camouflaged overscan).

--genus

barney

4-bit ActiMates Genus ID: barney, arthur, dw, teletubbies, or stego.

-p, --password

None

Optional passphrase for authenticated encryption (PBKDF2 + SHA-256-CTR + HMAC).

-r, --repeat-frames

3

Consecutive frames per packet for lossy compression resilience.

--start-frame

0

Frame index offset where barcode transmission begins.

--strip-width

16

Horizontal pixel width of the left-edge overscan strip (even integer $\ge 8$).

--delta

14

Per-channel differential luminance shift ($\pm \Delta$) used in stealth mode.

--keep-audio

False

Remuxes the original audio track via ffmpeg if installed.

decode Options

Flag

Default

Description

-i, --input

(Required)

Path to the encoded video file.

-o, --output-file

None

Optional file path to save raw decoded bytes instead of printing to stdout.

--mode

auto

Demodulator mode: auto, classic, or stealth.

-p, --password

None

Passphrase required if the stream was encrypted during encoding.

--strip-width

16

Overscan strip pixel width (must match the value used during encoding).

How stealth Mode Survives Lossy Video Compression

Standard YUV420p video codecs (MPEG-4, H.264) downsample chrominance ($C_b, C_r$) in $2 \times 2$ blocks and quantize $8 \times 8$ Discrete Cosine Transform (DCT) macroblocks, which easily destroys traditional single-pixel Least Significant Bit (LSB) steganography.

actimates_stego.py overcomes this using three techniques:

Macroblock-Aligned Differential Sub-Columns: For a 16-pixel strip, each vertical scanline cell is split into two $8\text{-pixel}$-wide columns (aligning cleanly with $8 \times 8$ DCT block boundaries). A binary 1 shifts the left half by $+\Delta$ and the right half by $-\Delta$; a binary 0 inverts the polarity.

Zero-Chroma-Shift RGB Modulation: Because the exact same $\pm \Delta$ offset is added to the local mean $(B, G, R)$ vector within safe studio headroom ($[16 + \Delta, 239 - \Delta]$), only luma ($Y$) changes while chrominance ($C_b, C_r$) remains flat across the cell.

Soft-Decision Frame Combining: If aggressive video re-compression causes single-frame CRC-16 failures, the decoder weights each frame's analog differential scores by its 0xAA sync-preamble SNR and sums them across repeated sequence numbers to recover clean packets.

Tip for Heavy Re-Compression: If your output video will pass through aggressive external transcoding, increase redundancy and differential contrast:

python actimates_stego.py encode -i input.mp4 -o robust.mp4 -m "Resilient payload" --mode stealth --repeat-frames 6 --delta 20

License & Historical Attribution

Released for educational, archival, and research purposes. ActiMates was originally developed by Microsoft Corporation (1997); all historical references to ActiMates patents and character Genus codes are included for protocol documentation and interoperability research.
