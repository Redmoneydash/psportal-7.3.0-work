# PS Portal PUP Decryption Analysis — libSecSrvWrapper.so + libota_decryption.so

## 1. cipher_decrypt_key_source_type_t (enum)

```c
// convert_cipher_decrypt_key_source_to_hal @ 0x77ac
// Takes w0 = cipher_decrypt_key_source_type_t
//   cmp w0, #0
//   cset w0, ne  → maps 0 → 0 (false), anything else → 1 (true)
// 
// This is a BOOLEAN enum:
//   0 = EMBEDDED (key material is in the struct / binary)
//   1 = TEE (key is in TrustZone, referenced by ID)
```

## 2. cipher_decrypt_embedded_key_id_t (enum)

```c
// convert_cipher_decrypt_key_id_to_hal @ 0x77bc
//   bti c
//   ret    ← IDENTITY FUNCTION. The enum value passes through unchanged.
//
// The HAL accepts the raw integer enum value as-is.
// Actual enum values need to be found in the PUP header or the sectrace trustlet.
```

## 3. cipher_decrypt_key_t struct layout (from convert_cipher_decrypt_key_to_hal @ 0x77c4)

```c
struct cipher_decrypt_key_t {
    uint32_t source;        // +0x00: 0=EMBEDDED, nonzero=TEE
    // If source == TEE (nonzero):
    uint8_t  key[16];       // +0x04: 16-byte raw AES-128 key (via ldur q0)
    // If source == EMBEDDED (0):
    uint32_t key_id;        // +0x04: embedded key ID enum value
};
// Total: 20 bytes (0x14)
```

**CRITICAL FINDING**: When `source == 1` (TEE), the key struct contains **a raw 16-byte AES-128 key at offset +4**. This key is copied verbatim into the HAL struct (`stur q0, [x1, #1]`). The key passes through userspace.

When `source == 0` (EMBEDDED), only a 1-byte key ID is sent (`strb w8, [x1, #1]`), and the trustlet looks up the actual key internally.

## 4. aes_128_gcm_decrypt @ 0x7a64

**This is a SOFTWARE decryption path.** It:
- Takes `cipher_decrypt_args_t*`, plaintext size, output buffer, tag buffer
- Calls what appears to be `EVP_CIPHER_CTX_new()` (0xbd30)
- Calls `EVP_CIPHER_CTX_ctrl()` (0xbd48) 
- Calls `convert_cipher_decrypt_args_to_hal` (0xbec8) to parse the args struct
- Performs AES-128-GCM decryption using OpenSSL EVP
- The key comes FROM the args struct (which may contain the raw 16B key per above)

**This means: if the PUP header specifies source=TEE with a raw key, the decryption can happen entirely in software.** The EVP path doesn't touch TrustZone.

## 5. HIDL Service Details

**Service**: `vendor.sie.hardware.sectrace@2.0::ISecure`
- Acquired via: `ISecure::getService("default", false)` at SecSrvWrapperContext::init()

**HIDL Method vtable offsets** (from `blr x10` indirect calls):

| Method | vtable offset | Ordinal |
|--------|--------------|---------|
| callSecService (cmd=0, sign) | [x8, #0x68] | 13 |
| callSecService (cmd=1, getKey) | [x8, #0x68] | 13 |
| callSecService (cmd=2, genUni) | [x8, #0x68] → different branch | 13 |
| hidl_ota_init | [x8, #0x88] | 17 |
| hidl_ota_init_header | [x8, #0x90] | 18 |
| hidl_ota_decrypt_body_page | [x8, #0x98] | 19 |
| hidl_ota_deinit | [x8, #0xa0] | 20 |

**callSecService cmd_t enum**:
```c
enum cmd_t {
    CMD_SIGN_DATA   = 0,  // sign_data_param, min size 0x28
    CMD_GET_KEY     = 1,  // get_key_param, min size 0x40 
    CMD_GEN_UNIQUE  = 2,  // gen_unique_key_param
};
```

From callSecService @ 0x70bc:
- `cmd=0`: validates `w21 >= 0x28`, field[0] < 8, dispatches to sign
- `cmd=1`: validates `w21 >= 0x40`, field[0] < 8, `field[0x18]` size check → GET_KEY
- `cmd=2`: dispatches to genUnique

## 6. getBoardSerial @ 0x7548

```c
int getBoardSerial(char* out, uint32_t len) {
    if (!out || len != 14) return -4;
    // calls callSecService(cmd=2, buffer, 0x6c)
    // copies 14 bytes from offset 0x0C of response to output
    return 0;
}
```
Board serial is 14 bytes, retrieved via CMD_GEN_UNIQUE (cmd=2) through the sectrace HAL.

## 7. PUP Decryption Flow

```
DecryptorImpl.decryptNative(input, output, major, minor, patch)
  → libota_decryption.so: decrypt_native()
    → cryo_ota_decrypt(input, output, version, handlers, cancel, shm, shm_size, context)
      → cryo_ota_open_files(input, output)
      → cryo_ota_read_plaintext_header()      // reads UNENCRYPTED header
      → cryo_ota_validate_plaintext_header()
      → cryo_ota_calculate_header_size()
      → cryo_ota_calculate_file_layout()
      → cryo_ota_decrypt_with_files()
        → handlers.ota_init(init_args)         // → hidl_ota_init → ISecure method 17
        → handlers.ota_init_header(header, offset, size)  // → method 18
        → loop: handlers.ota_decrypt_page(page_args)      // → method 19
        → handlers.ota_deinit()                // → method 20
      → cryo_ota_write_decrypted_body_page_to_disk()
```

## 8. Attack Vectors

### A. TEE Decryption Oracle (with root)
With root, call the sectrace HIDL service directly:
```bash
# From root shell, use service call or write a native binary:
# 1. Get ISecure handle
# 2. Call method 17 (ota_init) with init_args from PUP header
# 3. Call method 18 (ota_init_header) with encrypted header + shared memory
# 4. Loop: call method 19 (ota_decrypt_body_page) for each page
# 5. Call method 20 (ota_deinit)
# Decrypted pages come back through shared memory (ashmem)
```

The trustlet accepts arbitrary ciphertext pages - it's a **decryption oracle**. No key extraction needed.

### B. Software Key Path
If the PUP header's key struct has `source != 0` (TEE type), the raw 16-byte AES-128 key is IN the struct at +4. The `aes_128_gcm_decrypt` function uses it via EVP_* (OpenSSL). **If the key passes through userspace, we can intercept it** by:
1. Hooking `convert_cipher_decrypt_key_to_hal` and reading the 16B at [x0, #4]
2. Or reading the PUP header directly if it contains the key

### C. PUP Header Analysis
The PUP has a **plaintext header** (`cryo_ota_plaintext_header_t`) that is read first without decryption. It contains the file layout, version info, and possibly the key source/ID selection. Parsing this header from a captured PUP tells us which key path is used.

## 9. Files for further RE

All in `Desktop\share\`:
- `libSecSrvWrapper.so` — 59KB, the QSEE/sectrace bridge
- `libota_decryption.so` — 44KB, PUP decrypt JNI + cryo_ota_* logic  
- `Updater.apk` — 7MB, contains both .so files + Java
- `libqmaster_secure_uniqueid.so` — also uses sectrace for device ID
