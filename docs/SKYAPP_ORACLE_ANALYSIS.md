# PS Portal PUP Decryption Oracle — Full Analysis

## TrustZone App: `skyapp`

The PUP decryption trustlet is **`skyapp`**, loaded from `/vendor/firmware_mnt/image/skyapp.*`
(skyapp.mdt + skyapp.b00-b07, all extracted).

**Load call** (libsec_client.so @ 0xae98):
```c
QSEECom_start_app(&handle, "/vendor/firmware_mnt/image", "skyapp", shared_buf_size);
```

## Library Chain

```
Updater APK (Java)
  → libota_decryption.so (JNI, inside APK)
    → libSecSrvWrapper.so (HIDL client, /system/lib64/)
      → vendor.sie.hardware.sectrace@2.0 HIDL service
        → libsec_client.so (/vendor/lib64/)  ← THE ORACLE
          → libQSEEComAPI.so (/vendor/lib64/) → /dev/qseecom → TrustZone
```

## Command Protocol (from libsec_client.so disassembly)

Each OTA command builds a 0x150-byte struct on the stack, copies it to the QSEE shared buffer,
then calls `QSEECom_send_cmd`.

### Command IDs (first u32 in command struct)

| ID   | Function                      | Purpose                              |
|------|-------------------------------|--------------------------------------|
| 0xf2 | cryo_ota_init_header          | Send PUP header for validation       |
| 0xf3 | cryo_ota_decrypt_body_page    | Decrypt one page of PUP body         |

### cryo_ota_init (0xacd8)
1. Zeroes a 0x4b0-byte arena
2. Calls `calculate_shared_buffer_layout_for_command` 3× (3 command types)
3. Calls `calloc` for context
4. Calls `QSEECom_start_app("skyapp")` to load trustlet
5. Calls `calculate_shared_buffer_pointers_for_all_ota_commands` to set up shared memory regions
6. Sends an initial `QSEECom_send_cmd` to initialize the session
7. Populates context struct (> 0x8e8 bytes) with buffer pointers and sizes

### cryo_ota_init_header (0xb080)
- Input: x0=context, x1=packed(header_size<<32 | flags?), x2=header_data_ptr
- Command struct: [0]=0xf2, [8]=header_size(hi32 of x1), [0xc]=header_data
- Context offsets for shared buffers: +0x648(send), +0x650(send_len), +0x658(recv), +0x660(recv_len), +0x668(recv_buf)
- Result at context+0x788

### cryo_ota_decrypt_body_page (0xb1e0)
- Input: x0=context, w1=page_index, x2=output_buffer_ptr
- Command struct: [0]=0xf3, [8]=page_index, [0x10]=output_ptr
- Context offsets: +0x7a8(send), +0x7b0(send_len), +0x7b8(recv), +0x7c0(recv_len), +0x7c8(recv_buf)
- Min shared buf size: 0x14f (335 bytes) checked at 0xb220
- Result at context+0x8e8

### QSEECom_send_cmd arguments (decrypt_body_page @ 0xb2c8)
```
x0 = [[context][0x0]] — QSEE handle
x1 = [context+0x7a8]  — send buffer (command data)
w2 = [context+0x7b0]  — send buffer length
x3 = [context+0x7b8]  — receive buffer (decrypted output)
w4 = [context+0x7c0]  — receive buffer length
```

## TZ Commands (CLIENT_CMD)

| CMD | Name                | Purpose                            |
|-----|---------------------|------------------------------------|
| 1   | CLIENT_CMD1_GET_KEY | Get encryption key from TZ         |
| 2   | CLIENT_CMD2_SIGN_KEY| Sign/derive a key                  |
| 3   | CLIENT_CMD3_UNIQUE_ID| Get device unique ID (14 bytes)   |

## Key Imports (PLT)

| PLT Addr | Symbol                        | Purpose                    |
|----------|-------------------------------|----------------------------|
| 0xba10   | QSEECom_start_app             | Load TZ app               |
| 0xba20   | QSEECom_shutdown_app          | Unload TZ app             |
| 0xba40   | QSEECom_send_modified_cmd_64  | Send cmd (64-bit DMA)     |
| 0xba60   | QSEECom_send_cmd              | Send cmd (standard)       |
| 0xba50   | QSEECom_get_app_info          | Query app info            |
| 0xba70   | CreateDmabufHeapBufferAllocator| DMA-buf allocator        |
| 0xba90   | DmabufHeapAlloc               | DMA-buf allocation        |
| 0xbac0   | ioctl                         | /dev/qseecom ioctls       |

## Oracle Attack Strategy

With root on the device:

### Option A: Direct QSEE (simplest)
1. dlopen libQSEEComAPI.so + libsec_client.so
2. Call cryo_ota_init() → loads skyapp trustlet
3. Call cryo_ota_init_header(ctx, pup_header) → validates PUP header
4. For each page: cryo_ota_decrypt_body_page(ctx, page_idx, out_buf) → decrypted page
5. Call cryo_ota_deinit()

### Option B: HIDL Service (already running)
The `vendor.sie.hardware.sectrace@2.0-service` is running and exposes ISecure methods:
- ota_init (vtable offset 0x88, ordinal 17)
- ota_init_header (0x90, ordinal 18)
- ota_decrypt_body_page (0x98, ordinal 19)
- ota_deinit (0xa0, ordinal 20)

Can invoke via hwbinder from a root process using hwservicemanager.

### Option C: Standalone binary
Write a minimal ARM64 binary that:
1. Opens /dev/qseecom directly
2. Issues QSEECOM_IOCTL_LOAD_APP with "skyapp"
3. Sends command structs with proper IDs (0xf2 for header, 0xf3 for decrypt)
4. Reads decrypted pages from response buffer

## ISecure HIDL Transaction Codes (from BnHwSecure::onTransact)

| Code | Method | Bn Handler | Bp Stub | Purpose |
|------|--------|-----------|---------|---------|
| 1 | signData | 0x18d94 | 0x16438 | Sign data with TZ key |
| 2 | getKey | 0x18fb4 | 0x166cc | Get encryption key from TZ |
| 3 | genUniqueId | 0x19174 | 0x1690c | Generate device unique ID (14 bytes) |
| 4 | cipherDecrypt | 0x19334 | 0x16b4c | Direct cipher decrypt |
| 5 | otaInit | 0x19514 | 0x16dac | Initialize OTA session (loads skyapp trustlet) |
| 6 | otaInitHeader | 0x19914 | 0x1707c | Validate+process PUP header |
| 7 | otaDecryptPage | 0x19b20 | 0x17308 | Decrypt one PUP body page |
| 8 | otaTerm | 0x19d2c | 0x17594 | Terminate OTA session |

Argument types (C++ structs):
- `OtaInitArgs` — session config
- `OtaInitHeaderArgs` — PUP header data
- `OtaDecryptPageArgs` — page index + encrypted page data
- `CipherDecryptArgs` — direct cipher parameters
- `SecureStatus` — return status (callback)
- `IOtaDecryptCallbackHandler` — async decrypt callback

## Files Extracted

- skyapp.mdt + skyapp.b00-b07 (extracted, in trustlets/)
- libsec_client.so (53KB, the oracle lib)
- libQSEEComAPI.so (44KB, QSEE API)
- vendor.sie.hardware.sectrace@2.0.so (146KB, HIDL stubs)
- sectrace-service binary (21KB)
- Full kallsyms (17.6MB), iomem, cmdline

## Kernel Data Range (from iomem)
```
40000000-456fffff : System RAM
  40010000-427affff : Kernel code
  42a10000-42cfffff : Kernel data
```
Both init_task (0x42b61280) and selinux_enforcing (0x42cbd8b8) confirmed within kernel .data.
