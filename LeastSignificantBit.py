import io
from flask import Flask, request, send_file, render_template_string
from PIL import Image

app = Flask(__name__)
# Batasi ukuran maksimal upload gambar (misal: 10 MB) untuk mencegah DoS memori
app.config['MAX_CONTENT_LENGTH'] = 10 * 1024 * 1024

DELIMITER = "#####"

# --- FUNGSI LOGIKA LSB ---
def text_to_bin(text: str) -> str:
    return ''.join(format(ord(char), '08b') for char in text)

def encode_lsb_stream(image_stream, secret_message: str) -> io.BytesIO:
    img = Image.open(image_stream).convert('RGB')
    width, height = img.size
    pixels = img.load()

    full_message = secret_message + DELIMITER
    binary_message = text_to_bin(full_message)
    message_len = len(binary_message)

    max_capacity = width * height * 3
    if message_len > max_capacity:
        raise ValueError(
            f"Pesan terlalu panjang! Butuh {message_len} bit, "
            f"kapasitas gambar hanya {max_capacity} bit."
        )

    bit_idx = 0
    for y in range(height):
        for x in range(width):
            if bit_idx >= message_len:
                break
            r, g, b = pixels[x, y]

            if bit_idx < message_len:
                r = (r & ~1) | int(binary_message[bit_idx])
                bit_idx += 1
            if bit_idx < message_len:
                g = (g & ~1) | int(binary_message[bit_idx])
                bit_idx += 1
            if bit_idx < message_len:
                b = (b & ~1) | int(binary_message[bit_idx])
                bit_idx += 1

            pixels[x, y] = (r, g, b)
        if bit_idx >= message_len:
            break

    # Simpan hasil ke memori (RAM) sebagai PNG
    output_buffer = io.BytesIO()
    img.save(output_buffer, format="PNG")
    output_buffer.seek(0)
    return output_buffer

def decode_lsb_stream(image_stream) -> str:
    img = Image.open(image_stream).convert('RGB')
    width, height = img.size
    pixels = img.load()

    binary_data = []
    for y in range(height):
        for x in range(width):
            r, g, b = pixels[x, y]
            binary_data.append(str(r & 1))
            binary_data.append(str(g & 1))
            binary_data.append(str(b & 1))

    all_bits = ''.join(binary_data)
    decoded_chars = []
    
    for i in range(0, len(all_bits), 8):
        byte = all_bits[i:i+8]
        if len(byte) < 8:
            break
        decoded_chars.append(chr(int(byte, 2)))
        current_text = ''.join(decoded_chars)
        
        if current_text.endswith(DELIMITER):
            return current_text[:-len(DELIMITER)]

    return "[!] Tidak ditemukan pesan rahasia atau file bukan gambar stego LSB yang valid."

# --- ANTARMUKA WEB (HTML + CSS) ---
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>LSB Steganography // Utility</title>
    <style>
        :root {
            --bg-main: #0c0c0d;
            --bg-surface: #141416;
            --bg-input: #09090a;
            --border-color: #27272a;
            --border-focus: #a1a1aa;
            --text-primary: #f4f4f5;
            --text-muted: #71717a;
            --accent: #e4e4e7;
            --accent-text: #09090b;
            --danger: #ef4444;
            --success: #10b981;
            --font-sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
            --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        }

        * {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }

        body {
            font-family: var(--font-sans);
            background-color: var(--bg-main);
            color: var(--text-primary);
            line-height: 1.5;
            padding: 48px 24px;
            max-width: 920px;
            margin: 0 auto;
            -webkit-font-smoothing: antialiased;
        }

        /* Header minimal tanpa ikon dekoratif berlebihan */
        header {
            border-bottom: 1px solid var(--border-color);
            padding-bottom: 20px;
            margin-bottom: 32px;
            display: flex;
            justify-content: space-between;
            align-items: flex-end;
            flex-wrap: wrap;
            gap: 12px;
        }

        .title-group h1 {
            font-size: 1.25rem;
            font-weight: 600;
            letter-spacing: -0.02em;
            font-family: var(--font-mono);
        }

        .title-group p {
            font-size: 0.85rem;
            color: var(--text-muted);
            margin-top: 4px;
        }

        .badge {
            font-family: var(--font-mono);
            font-size: 0.75rem;
            color: var(--text-muted);
            border: 1px solid var(--border-color);
            padding: 3px 8px;
            background-color: var(--bg-surface);
        }

        /* Notifikasi Output */
        .status-box {
            border: 1px solid var(--border-color);
            background-color: var(--bg-surface);
            padding: 16px;
            margin-bottom: 32px;
            font-family: var(--font-mono);
            font-size: 0.875rem;
        }

        .status-box.error {
            border-left: 3px solid var(--danger);
        }

        .status-box.success {
            border-left: 3px solid var(--success);
        }

        .status-label {
            display: block;
            font-size: 0.75rem;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: var(--text-muted);
            margin-bottom: 8px;
        }

        .status-box.error .status-label { color: var(--danger); }
        .status-box.success .status-label { color: var(--success); }

        .output-payload {
            display: block;
            white-space: pre-wrap;
            word-break: break-all;
            color: var(--text-primary);
            background-color: var(--bg-input);
            padding: 12px;
            border: 1px solid var(--border-color);
        }

        /* Layout Split 2 Kolom Flat dengan Garis Pemisah Tunggal (Tanpa Card) */
        .workspace {
            display: grid;
            grid-template-columns: 1fr 1fr;
            border: 1px solid var(--border-color);
            background-color: var(--bg-surface);
        }

        .pane {
            padding: 28px;
            display: flex;
            flex-direction: column;
            justify-content: space-between;
        }

        .pane:first-child {
            border-right: 1px solid var(--border-color);
        }

        .pane-header {
            margin-bottom: 24px;
        }

        .pane-step {
            font-family: var(--font-mono);
            font-size: 0.75rem;
            color: var(--text-muted);
            display: block;
            margin-bottom: 4px;
        }

        .pane-header h2 {
            font-size: 1rem;
            font-weight: 600;
            letter-spacing: -0.01em;
        }

        .form-group {
            margin-bottom: 20px;
        }

        label {
            display: block;
            font-size: 0.8rem;
            font-weight: 500;
            color: var(--text-muted);
            margin-bottom: 8px;
        }

        /* Input File Kustom yang Rapi */
        input[type="file"] {
            width: 100%;
            font-family: var(--font-mono);
            font-size: 0.8rem;
            color: var(--text-muted);
            background-color: var(--bg-input);
            border: 1px solid var(--border-color);
            padding: 8px;
            cursor: pointer;
        }

        input[type="file"]::file-selector-button {
            font-family: var(--font-mono);
            font-size: 0.75rem;
            background-color: var(--bg-surface);
            color: var(--text-primary);
            border: 1px solid var(--border-color);
            padding: 6px 12px;
            margin-right: 12px;
            cursor: pointer;
            transition: border-color 0.15s ease;
        }

        input[type="file"]::file-selector-button:hover {
            border-color: var(--border-focus);
        }

        textarea {
            width: 100%;
            background-color: var(--bg-input);
            border: 1px solid var(--border-color);
            color: var(--text-primary);
            font-family: var(--font-mono);
            font-size: 0.85rem;
            padding: 12px;
            resize: vertical;
            min-height: 110px;
            transition: border-color 0.15s ease;
        }

        textarea:focus, input[type="file"]:focus {
            outline: none;
            border-color: var(--border-focus);
        }

        textarea::placeholder {
            color: #3f3f46;
        }

        /* Tombol Flat Kontras Tinggi */
        button {
            width: 100%;
            padding: 11px 16px;
            font-family: var(--font-mono);
            font-size: 0.825rem;
            font-weight: 600;
            cursor: pointer;
            border: 1px solid var(--accent);
            background-color: var(--accent);
            color: var(--accent-text);
            transition: background-color 0.15s ease, color 0.15s ease;
        }

        button:hover {
            background-color: transparent;
            color: var(--accent);
        }

        button.secondary {
            background-color: transparent;
            color: var(--text-primary);
            border: 1px solid var(--border-color);
        }

        button.secondary:hover {
            border-color: var(--text-primary);
        }

        .hint {
            font-size: 0.75rem;
            color: var(--text-muted);
            margin-top: 6px;
            display: block;
        }

        footer {
            margin-top: 24px;
            font-family: var(--font-mono);
            font-size: 0.75rem;
            color: var(--text-muted);
            display: flex;
            justify-content: space-between;
        }

        @media (max-width: 720px) {
            .workspace {
                grid-template-columns: 1fr;
            }
            .pane:first-child {
                border-right: none;
                border-bottom: 1px solid var(--border-color);
            }
        }
    </style>
</head>
<body>

    <header>
        <div class="title-group">
            <h1>LSB_STEGANOGRAPHY</h1>
            <p>Penyisipan dan ekstraksi payload bit-rendah pada citra lossless.</p>
        </div>
        <span class="badge">MODE: RGB-8BIT // IN-MEMORY</span>
    </header>

    {% if error %}
    <div class="status-box error">
        <span class="status-label">[ERROR_LOG]</span>
        {{ error }}
    </div>
    {% endif %}

    {% if extracted_message %}
    <div class="status-box success">
        <span class="status-label">[PAYLOAD_EXTRACTED]</span>
        <code class="output-payload">{{ extracted_message }}</code>
    </div>
    {% endif %}

    <main class="workspace">
        <!-- Pane Kiri: Encode -->
        <section class="pane">
            <div>
                <div class="pane-header">
                    <span class="pane-step">01 // EMBED</span>
                    <h2>Sisipkan Pesan</h2>
                </div>
                <form action="/encode" method="POST" enctype="multipart/form-data" id="encode-form">
                    <div class="form-group">
                        <label for="cover-img">Gambar Cover (PNG / JPG)</label>
                        <input type="file" id="cover-img" name="image" accept="image/*" required>
                        <span class="hint">Output otomatis dikonversi ke PNG lossless.</span>
                    </div>

                    <div class="form-group">
                        <label for="secret-msg">Payload Pesan</label>
                        <textarea id="secret-msg" name="message" placeholder="Masukkan teks rahasia..." required></textarea>
                    </div>
                </form>
            </div>
            <button type="submit" form="encode-form">ENKRIPSI BIT &amp; UNDUH PNG</button>
        </section>

        <!-- Pane Kanan: Decode -->
        <section class="pane">
            <div>
                <div class="pane-header">
                    <span class="pane-step">02 // EXTRACT</span>
                    <h2>Baca Pesan</h2>
                </div>
                <form action="/decode" method="POST" enctype="multipart/form-data" id="decode-form">
                    <div class="form-group">
                        <label for="stego-img">Gambar Stego (Wajib PNG)</label>
                        <input type="file" id="stego-img" name="image" accept="image/png" required>
                        <span class="hint">Kompresi lossy (JPEG/WhatsApp) akan merusak bit LSB.</span>
                    </div>
                </form>
            </div>
            <button type="submit" form="decode-form" class="secondary">EKSTRAK PAYLOAD</button>
        </section>
    </main>

    <footer>
        <span>DELIMITER: #####</span>
        <span>MAX_UPLOAD: 10MB</span>
    </footer>

</body>
</html>
"""

# --- ROUTING FLASK ---
@app.route('/', methods=['GET'])
def index():
    return render_template_string(HTML_TEMPLATE)

@app.route('/encode', methods=['POST'])
def encode():
    if 'image' not in request.files or request.files['image'].filename == '':
        return render_template_string(HTML_TEMPLATE, error="Harap pilih file gambar terlebih dahulu.")
    
    file = request.files['image']
    message = request.form.get('message', '')

    if not message:
        return render_template_string(HTML_TEMPLATE, error="Pesan rahasia tidak boleh kosong.")

    try:
        output_buffer = encode_lsb_stream(file.stream, message)
        return send_file(
            output_buffer,
            mimetype='image/png',
            as_attachment=True,
            download_name='stego_result.png'
        )
    except Exception as e:
        return render_template_string(HTML_TEMPLATE, error=str(e))

@app.route('/decode', methods=['POST'])
def decode():
    if 'image' not in request.files or request.files['image'].filename == '':
        return render_template_string(HTML_TEMPLATE, error="Harap pilih file gambar stego.")
    
    file = request.files['image']
    try:
        extracted = decode_lsb_stream(file.stream)
        return render_template_string(HTML_TEMPLATE, extracted_message=extracted)
    except Exception as e:
        return render_template_string(HTML_TEMPLATE, error=f"Gagal memproses gambar: {str(e)}")

if __name__ == '__main__':
    # Jalankan di localhost port 5000
    app.run(debug=False, host='127.0.0.1', port=5000)