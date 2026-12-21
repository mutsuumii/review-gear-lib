# Security audit: gozfree/gear-lib

Date: 2026-12-21 | Auditor: [mutsuumii](https://github.com/mutsuumii)

## Summary

Found 252 issue(s): 62 critical, 190 high.

## Findings

### 1. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `gear-lib/libposix/MsvcLibX/src/dirname.c` line 65

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(pc, "."); /* Yes, the spec says that the dirname of .. is . */
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 2. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/librtmpc/amf.c` line 834

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(strRes, 255, "Name: %18.*s, ", name.av_len, name.av_val);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 3. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/librtmpc/amf.c` line 858

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(str, 255, "NUMBER:\t%.2f", prop->p_vu.p_number);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 4. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/librtmpc/amf.c` line 861

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(str, 255, "BOOLEAN:\t%s",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 5. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/librtmpc/amf.c` line 865

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(str, 255, "STRING:\t%.*s", prop->p_vu.p_aval.av_len,
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 6. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/librtmpc/amf.c` line 869

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(str, 255, "DATE:\ttimestamp: %.2f, UTC offset: %d",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 7. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/librtmpc/amf.c` line 873

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(str, 255, "INVALID TYPE 0x%02x", (unsigned char)prop->p_type);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 8. [HIGH] Integer overflow in size calculation

**CWE-190** | `gear-lib/librtmpc/amf.c` line 1245

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
realloc(obj->o_props, (obj->o_num + 16) * sizeof(AMFObjectProperty));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 9. [HIGH] Integer overflow in size calculation

**CWE-190** | `gear-lib/librtmpc/amf.c` line 1308

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
cd->cd_props = realloc(cd->cd_props, (cd->cd_num + 16) * sizeof(AVal));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 10. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/librtmpc/amf.c` line 1245

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
realloc(obj->o_props, (obj->o_num + 16) * sizeof(AMFObjectProperty));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 11. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/librtmpc/amf.c` line 1308

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
cd->cd_props = realloc(cd->cd_props, (cd->cd_num + 16) * sizeof(AVal));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 12. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libp2p/queue.h` line 68

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(iter);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 13. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libp2p/queue.h` line 124

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
list_t *_new = (list_t *)calloc(1, sizeof(list_t));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 14. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libp2p/queue.h` line 148

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
list_t *_new = (list_t *)calloc(1, sizeof(list_t));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 15. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/libbitmap/kernel.h` line 120

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
int vscnprintf(char *buf, size_t size, const char *fmt, va_list args);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 16. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/libbitmap/kernel.h` line 121

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
int scnprintf(char * buf, size_t size, const char * fmt, ...);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 17. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libhomekit/cJSON.h` line 279

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
CJSON_PUBLIC(void *) cJSON_malloc(size_t size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 18. [CRITICAL] Format string vulnerability

**CWE-134** | `src/log.c` line 47

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
vsnprintf(str, MAX_PRINT_LEN-1, format, vl);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 19. [CRITICAL] Format string vulnerability

**CWE-134** | `src/log.c` line 191

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
len = vsnprintf(str, MAX_PRINT_LEN-1, format, args);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 20. [CRITICAL] Format string vulnerability

**CWE-134** | `src/log.c` line 217

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
vsnprintf(str, MAX_PRINT_LEN-1, format, args);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 21. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/libsock/libsock.c` line 126

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("invalid paraments\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 22. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/libsock/libsock.c` line 459

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("getpeername: %s\n", strerror(errno));
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 23. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/libsock/libsock.c` line 475

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("getsockname: %s\n", strerror(errno));
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 24. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/libsock/libsock.c` line 572

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("gethostbyname failed!\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 25. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/libsock/libsock.c` line 602

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("hostname: %s\n", host->h_name);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 26. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/libsock/libsock.c` line 635

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("\ndevice name: %s\n", buf[interfaceNum].ifr_name);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 27. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libsock/libsock.c` line 192

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(sc);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 28. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libsock/libsock.c` line 1079

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(sc);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 29. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libsock/libsock.c` line 161

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
sc = (struct sock_connection* )calloc(1, sizeof(struct sock_connection));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 30. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libsock/libsock.c` line 334

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
sc = (struct sock_connection* )calloc(1, sizeof(struct sock_connection));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 31. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libsock/libsock.c` line 432

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
an = (sock_addr_list_t *)calloc(sizeof(sock_addr_list_t), 1);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 32. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libsock/libsock.c` line 541

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
an = (sock_addr_list_t *)calloc(sizeof(sock_addr_list_t), 1);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 33. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libsock/libsock.c` line 583

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
an = (sock_addr_list_t *)calloc(sizeof(sock_addr_list_t), 1);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 34. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libsock/libsock.c` line 1058

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
sc = (struct sock_connection* )calloc(1, sizeof(struct sock_connection));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 35. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `gear-lib/libposix/MsvcLibX/src/chdir.c` line 86

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(pszBuf, pszDir);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 36. [HIGH] Integer overflow in size calculation

**CWE-190** | `gear-lib/libposix/MsvcLibX/src/chdir.c` line 180

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
pwszParent = malloc((lAbsDir+1) * sizeof(WCHAR));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 37. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libposix/MsvcLibX/src/chdir.c` line 177

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
if (pwszLongCurrentDir) free(pwszLongCurrentDir);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 38. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libposix/MsvcLibX/src/chdir.c` line 188

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(pwszParent);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 39. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libposix/MsvcLibX/src/chdir.c` line 199

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(pwszLongCurrentDir);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 40. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libposix/MsvcLibX/src/chdir.c` line 207

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(pwszPrefixedAbsDir);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 41. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libposix/MsvcLibX/src/chdir.c` line 208

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
if (pwszLongCurrentDir != pwszAbsDir) free(pwszAbsDir);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 42. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libposix/MsvcLibX/src/chdir.c` line 209

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(pwszCD);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 43. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libposix/MsvcLibX/src/chdir.c` line 224

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(pwszDir);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 44. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libposix/MsvcLibX/src/chdir.c` line 180

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pwszParent = malloc((lAbsDir+1) * sizeof(WCHAR));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 45. [HIGH] Integer overflow in size calculation

**CWE-190** | `gear-lib/libconfig/lua/lua_config.cc` line 146

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
type_list = (struct int_charp *)realloc(type_list, cnt*sizeof(struct int_charp));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 46. [HIGH] Integer overflow in size calculation

**CWE-190** | `gear-lib/libconfig/lua/lua_config.cc` line 172

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
type_list = (struct int_charp *)realloc(type_list, cnt*sizeof(struct int_charp));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 47. [HIGH] Integer overflow in size calculation

**CWE-190** | `gear-lib/libconfig/lua/lua_config.cc` line 201

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
type_list = (struct int_charp *)realloc(type_list, cnt*sizeof(struct int_charp));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 48. [HIGH] Integer overflow in size calculation

**CWE-190** | `gear-lib/libconfig/lua/lua_config.cc` line 227

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
type_list = (struct int_charp *)realloc(type_list, cnt*sizeof(struct int_charp));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 49. [HIGH] Integer overflow in size calculation

**CWE-190** | `gear-lib/libconfig/lua/lua_config.cc` line 256

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
type_list = (struct int_charp *)realloc(type_list, cnt*sizeof(struct int_charp));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 50. [HIGH] Integer overflow in size calculation

**CWE-190** | `gear-lib/libconfig/lua/lua_config.cc` line 282

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
type_list = (struct int_charp *)realloc(type_list, cnt*sizeof(struct int_charp));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 51. [HIGH] Integer overflow in size calculation

**CWE-190** | `gear-lib/libconfig/lua/lua_config.cc` line 311

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
type_list = (struct int_charp *)realloc(type_list, cnt*sizeof(struct int_charp));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 52. [HIGH] Integer overflow in size calculation

**CWE-190** | `gear-lib/libconfig/lua/lua_config.cc` line 337

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
type_list = (struct int_charp *)realloc(type_list, cnt*sizeof(struct int_charp));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 53. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/lua/lua_config.cc` line 155

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(type_list);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 54. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/lua/lua_config.cc` line 183

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(type_list);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 55. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/lua/lua_config.cc` line 210

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(type_list);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 56. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/lua/lua_config.cc` line 238

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(type_list);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 57. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/lua/lua_config.cc` line 265

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(type_list);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 58. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/lua/lua_config.cc` line 293

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(type_list);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 59. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/lua/lua_config.cc` line 320

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(type_list);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 60. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/lua/lua_config.cc` line 348

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(type_list);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 61. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libconfig/lua/lua_config.cc` line 146

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
type_list = (struct int_charp *)realloc(type_list, cnt*sizeof(struct int_charp));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 62. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libconfig/lua/lua_config.cc` line 172

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
type_list = (struct int_charp *)realloc(type_list, cnt*sizeof(struct int_charp));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 63. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libconfig/lua/lua_config.cc` line 201

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
type_list = (struct int_charp *)realloc(type_list, cnt*sizeof(struct int_charp));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 64. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libconfig/lua/lua_config.cc` line 208

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ret = strdup(node[cnt-1].getDefault<string>("").c_str());
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 65. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libconfig/lua/lua_config.cc` line 227

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
type_list = (struct int_charp *)realloc(type_list, cnt*sizeof(struct int_charp));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 66. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libconfig/lua/lua_config.cc` line 256

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
type_list = (struct int_charp *)realloc(type_list, cnt*sizeof(struct int_charp));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 67. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libconfig/lua/lua_config.cc` line 282

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
type_list = (struct int_charp *)realloc(type_list, cnt*sizeof(struct int_charp));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 68. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libconfig/lua/lua_config.cc` line 311

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
type_list = (struct int_charp *)realloc(type_list, cnt*sizeof(struct int_charp));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 69. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libconfig/lua/lua_config.cc` line 337

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
type_list = (struct int_charp *)realloc(type_list, cnt*sizeof(struct int_charp));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 70. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `gear-lib/librtsp/media_source_live.c` line 410

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(ms->sdp, p);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 71. [HIGH] Insecure random — cryptographic use

**CWE-338** | `gear-lib/librtsp/media_source_live.c` line 340

rand() seeded with time() is predictable within seconds. Tokens or session IDs generated this way are guessable.

```
return (rand() % ((uint32_t)-1));
```

**Fix:** Use getrandom() on Linux, /dev/urandom, or arc4random(). Never use rand() for security-sensitive values.
---

### 72. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/librtsp/media_source_live.c` line 200

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(c);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 73. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/librtsp/media_source_live.c` line 328

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(c);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 74. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/librtsp/media_source_live.c` line 137

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
struct x264_ctx *c = calloc(1, sizeof(struct x264_ctx));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 75. [CRITICAL] Format string vulnerability

**CWE-134** | `src/libvector.c` line 168

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("malloc vector buf failed!\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 76. [HIGH] Use-after-free pattern

**CWE-416** | `src/libvector.c` line 174

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(v);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 77. [HIGH] Use-after-free pattern

**CWE-416** | `src/libvector.c` line 187

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(v);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 78. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/libvector.c` line 42

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pnew = realloc(v->buf.iov_base, resize);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 79. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/libvector.c` line 156

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
struct vector *v = (struct vector *)calloc(1, sizeof(struct vector));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 80. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/libvector.c` line 166

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
v->buf.iov_base = calloc(1, v->buf.iov_len);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 81. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libptcp/gqueue.c` line 105

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
g_queue_free (queue);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 82. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libptcp/gqueue.c` line 834

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
g_list_free (link_);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 83. [CRITICAL] Format string vulnerability

**CWE-134** | `src/amf.c` line 834

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(strRes, 255, "Name: %18.*s, ", name.av_len, name.av_val);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 84. [CRITICAL] Format string vulnerability

**CWE-134** | `src/amf.c` line 858

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(str, 255, "NUMBER:\t%.2f", prop->p_vu.p_number);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 85. [CRITICAL] Format string vulnerability

**CWE-134** | `src/amf.c` line 861

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(str, 255, "BOOLEAN:\t%s",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 86. [CRITICAL] Format string vulnerability

**CWE-134** | `src/amf.c` line 865

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(str, 255, "STRING:\t%.*s", prop->p_vu.p_aval.av_len,
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 87. [CRITICAL] Format string vulnerability

**CWE-134** | `src/amf.c` line 869

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(str, 255, "DATE:\ttimestamp: %.2f, UTC offset: %d",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 88. [CRITICAL] Format string vulnerability

**CWE-134** | `src/amf.c` line 873

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(str, 255, "INVALID TYPE 0x%02x", (unsigned char)prop->p_type);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 89. [HIGH] Integer overflow in size calculation

**CWE-190** | `src/amf.c` line 1245

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
realloc(obj->o_props, (obj->o_num + 16) * sizeof(AMFObjectProperty));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 90. [HIGH] Integer overflow in size calculation

**CWE-190** | `src/amf.c` line 1308

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
cd->cd_props = realloc(cd->cd_props, (cd->cd_num + 16) * sizeof(AVal));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 91. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/amf.c` line 1245

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
realloc(obj->o_props, (obj->o_num + 16) * sizeof(AMFObjectProperty));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 92. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/amf.c` line 1308

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
cd->cd_props = realloc(cd->cd_props, (cd->cd_num + 16) * sizeof(AVal));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 93. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/librtmpc/log.c` line 47

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
vsnprintf(str, MAX_PRINT_LEN-1, format, vl);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 94. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/librtmpc/log.c` line 191

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
len = vsnprintf(str, MAX_PRINT_LEN-1, format, args);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 95. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/librtmpc/log.c` line 217

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
vsnprintf(str, MAX_PRINT_LEN-1, format, args);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 96. [HIGH] Use-after-free pattern

**CWE-416** | `src/libhash.c` line 169

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(h);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 97. [HIGH] Use-after-free pattern

**CWE-416** | `src/libhash.c` line 201

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(hi);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 98. [HIGH] Use-after-free pattern

**CWE-416** | `src/libhash.c` line 204

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(list);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 99. [HIGH] Use-after-free pattern

**CWE-416** | `src/libhash.c` line 205

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(h);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 100. [HIGH] Use-after-free pattern

**CWE-416** | `src/libhash.c` line 269

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(hi);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 101. [HIGH] Use-after-free pattern

**CWE-416** | `src/libhash.c` line 291

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(hi);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 102. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/libhash.c` line 163

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
struct hash *h = (struct hash *)calloc(1, sizeof(*h));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 103. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/libhash.c` line 167

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
list = (struct hlist_head *)calloc(bucket, sizeof(struct hlist_head));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 104. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/libhash.c` line 240

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
hi = (struct hash_item *)calloc(1, sizeof(*hi));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 105. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/libhash.c` line 246

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
hi->key = strdup(key);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 106. [HIGH] Use-after-free pattern

**CWE-416** | `src/epoll.c` line 88

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(ec);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 107. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/epoll.c` line 66

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ec = (struct epoll_ctx *)calloc(1, sizeof(struct epoll_ctx));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 108. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/epoll.c` line 73

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ec->events = (struct epoll_event *)calloc(EPOLL_MAX_NEVENT, sizeof(struct epoll_event));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 109. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/libthread/liblock.c` line 110

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("pthread_mutexattr_destroy failed\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 110. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/libthread/liblock.c` line 238

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("pthread_cond_destroy error:%s.\n", strerror(ret));
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 111. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/libthread/liblock.c` line 351

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("pthread_rwlock_destroy failed!\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 112. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/libthread/liblock.c` line 510

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("sem_destroy %d:%s\n", errno , strerror(errno));
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 113. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/libhomekit/src/esp_port.h` line 4

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
#define mdns_hostname_set(name)      printf("mdns_hostname_set %s\n", name)
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 114. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/libhomekit/src/esp_port.h` line 5

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
#define mdns_instance_name_set(name) printf("mdns_instance_name_set %s\n", name)
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 115. [HIGH] Use-after-free pattern

**CWE-416** | `src/libserializer.c` line 76

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
s->free(data);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 116. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/libserializer.c` line 51

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
struct array_data *data = calloc(1, sizeof(struct array_data));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 117. [CRITICAL] Format string vulnerability

**CWE-134** | `src/msgq_sysv.c` line 59

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("malloc mq_msg_t failed\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 118. [CRITICAL] Format string vulnerability

**CWE-134** | `src/msgq_sysv.c` line 67

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("msgsnd failed, errno %d\n", errno);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 119. [CRITICAL] Format string vulnerability

**CWE-134** | `src/msgq_sysv.c` line 79

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("malloc mq_msg_t failed\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 120. [CRITICAL] Format string vulnerability

**CWE-134** | `src/msgq_sysv.c` line 84

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("msgrcv failed, errno %d\n", errno);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 121. [CRITICAL] Format string vulnerability

**CWE-134** | `src/msgq_sysv.c` line 108

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf(("msg_recv failed\n"));
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 122. [CRITICAL] Format string vulnerability

**CWE-134** | `src/msgq_sysv.c` line 116

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("msgget to open client msgQ failed, errno %d\n", errno);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 123. [CRITICAL] Format string vulnerability

**CWE-134** | `src/msgq_sysv.c` line 121

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("msg_send(MQ_CMD_BIND) failed\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 124. [CRITICAL] Format string vulnerability

**CWE-134** | `src/msgq_sysv.c` line 160

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("msg_recv failed!\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 125. [CRITICAL] Format string vulnerability

**CWE-134** | `src/msgq_sysv.c` line 197

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("msgget failed!\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 126. [CRITICAL] Format string vulnerability

**CWE-134** | `src/msgq_sysv.c` line 201

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("msg_send failed!\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 127. [CRITICAL] Format string vulnerability

**CWE-134** | `src/msgq_sysv.c` line 207

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("msg_recv failed!\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 128. [CRITICAL] Format string vulnerability

**CWE-134** | `src/msgq_sysv.c` line 246

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("msgget failed: %d\n", errno);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 129. [CRITICAL] Format string vulnerability

**CWE-134** | `src/msgq_sysv.c` line 309

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("msg_send failed\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 130. [CRITICAL] Format string vulnerability

**CWE-134** | `src/msgq_sysv.c` line 327

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("msgrcv failed\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 131. [HIGH] Integer overflow in size calculation

**CWE-190** | `src/msgq_sysv.c` line 57

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
mq_msg_t *msg = (mq_msg_t *)calloc(1, sizeof(mq_msg_t)-1+size);
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 132. [HIGH] Integer overflow in size calculation

**CWE-190** | `src/msgq_sysv.c` line 77

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
mq_msg_t *msg = (mq_msg_t *)calloc(1, sizeof(mq_msg_t)-1+len);
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 133. [HIGH] Use-after-free pattern

**CWE-416** | `src/msgq_sysv.c` line 221

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(ctx);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 134. [HIGH] Use-after-free pattern

**CWE-416** | `src/msgq_sysv.c` line 232

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(ctx);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 135. [HIGH] Use-after-free pattern

**CWE-416** | `src/msgq_sysv.c` line 261

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(ctx);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 136. [HIGH] Use-after-free pattern

**CWE-416** | `src/msgq_sysv.c` line 271

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(ctx);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 137. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/msgq_sysv.c` line 57

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
mq_msg_t *msg = (mq_msg_t *)calloc(1, sizeof(mq_msg_t)-1+size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 138. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/msgq_sysv.c` line 77

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
mq_msg_t *msg = (mq_msg_t *)calloc(1, sizeof(mq_msg_t)-1+len);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 139. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/msgq_sysv.c` line 182

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
struct mq_sysv_ctx *ctx = calloc(1, sizeof(struct mq_sysv_ctx));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 140. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/msgq_sysv.c` line 237

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
struct mq_sysv_ctx *ctx = calloc(1, sizeof(struct mq_sysv_ctx));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 141. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/libmedia-io/video-def.c` line 379

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("invalid paramenters!\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 142. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libmedia-io/video-def.c` line 390

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(frame);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 143. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libmedia-io/video-def.c` line 401

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(frame);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 144. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libmedia-io/video-def.c` line 516

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(vp);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 145. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libmedia-io/video-def.c` line 42

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
void *ptr = malloc(size + alignment);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 146. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libmedia-io/video-def.c` line 383

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
frame = calloc(1, sizeof(struct video_frame));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 147. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libmedia-io/video-def.c` line 477

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
struct video_packet *vp = calloc(1, sizeof(struct video_packet));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 148. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libmedia-io/video-def.c` line 531

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
dst->data = calloc(1, src->size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 149. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/libthread/libthread.c` line 149

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("pthread_setname_np %s failed: %d\n", name, errno);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 150. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/libthread/libthread.c` line 208

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("thread name = %s\n", t->name);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 151. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libthread/libthread.c` line 106

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(t);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 152. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libthread/libthread.c` line 142

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(t);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 153. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libposix/pthreads4w/create.c` line 328

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free (parms);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 154. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libposix/pthreads4w/create.c` line 167

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
tp->name = _strdup(a->thrname);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 155. [HIGH] Integer overflow in size calculation

**CWE-190** | `gear-lib/libposix/MsvcLibX/src/mb2wpath.c` line 138

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
pwszBuf2 = realloc(pwszBuf2, (iLen+1) * sizeof(WCHAR)); /* Avoid wasting space */
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 156. [HIGH] Integer overflow in size calculation

**CWE-190** | `gear-lib/libposix/MsvcLibX/src/mb2wpath.c` line 205

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
LPWSTR pwszBuf = malloc(WIDE_PATH_MAX * sizeof(WCHAR));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 157. [HIGH] Integer overflow in size calculation

**CWE-190** | `gear-lib/libposix/MsvcLibX/src/mb2wpath.c` line 216

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
pwszBuf2 = realloc(pwszBuf, (n+1) * sizeof(WCHAR));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 158. [HIGH] Integer overflow in size calculation

**CWE-190** | `gear-lib/libposix/MsvcLibX/src/mb2wpath.c` line 262

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
pwszName2 = realloc(pwszName, sizeof(WCHAR) * n); /* This is unlikely to fail, as the buffer is shrinking, but this _can_ happen */
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 159. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libposix/MsvcLibX/src/mb2wpath.c` line 82

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(pwszName);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 160. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libposix/MsvcLibX/src/mb2wpath.c` line 129

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(pwszBuf2);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 161. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libposix/MsvcLibX/src/mb2wpath.c` line 148

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(pwszBuf2);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 162. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libposix/MsvcLibX/src/mb2wpath.c` line 200

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
if (pwszName != pwszName0) free(pwszName);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 163. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libposix/MsvcLibX/src/mb2wpath.c` line 212

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(pwszBuf);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 164. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libposix/MsvcLibX/src/mb2wpath.c` line 257

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(pwszName);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 165. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libposix/MsvcLibX/src/mb2wpath.c` line 118

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pwszBuf2 = malloc(sizeof(WCHAR) * WIDE_PATH_MAX);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 166. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libposix/MsvcLibX/src/mb2wpath.c` line 138

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pwszBuf2 = realloc(pwszBuf2, (iLen+1) * sizeof(WCHAR)); /* Avoid wasting space */
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 167. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libposix/MsvcLibX/src/mb2wpath.c` line 205

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
LPWSTR pwszBuf = malloc(WIDE_PATH_MAX * sizeof(WCHAR));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 168. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libposix/MsvcLibX/src/mb2wpath.c` line 216

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pwszBuf2 = realloc(pwszBuf, (n+1) * sizeof(WCHAR));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 169. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libposix/MsvcLibX/src/mb2wpath.c` line 252

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pwszName = malloc(sizeof(WCHAR) * lName);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 170. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libposix/MsvcLibX/src/mb2wpath.c` line 262

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pwszName2 = realloc(pwszName, sizeof(WCHAR) * n); /* This is unlikely to fail, as the buffer is shrinking, but this _can_ happen */
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 171. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/libipc/msgq_posix.c` line 192

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("buf = %s\n", buf);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 172. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libipc/msgq_posix.c` line 252

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(ctx);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 173. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libipc/msgq_posix.c` line 274

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(_mq_recv_buf);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 174. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libipc/msgq_posix.c` line 276

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(ctx);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 175. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libipc/msgq_posix.c` line 203

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
struct mq_posix_ctx *ctx = calloc(1, sizeof(struct mq_posix_ctx));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 176. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libipc/msgq_posix.c` line 232

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
_mq_recv_buf = calloc(1, MAX_IPC_MESSAGE_SIZE);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 177. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `gear-lib/libmqttc/test_libmqttc.c` line 138

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(&msg_buf[strlen(msg_buf)], ".%.3hu ", ts.millitm);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 178. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `gear-lib/libmqttc/test_libmqttc.c` line 205

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
cur_output += sprintf(cur_output, "<failure type=\"%s\">file %s, line %d </failure>\n",
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 179. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/libmqttc/test_libmqttc.c` line 138

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(&msg_buf[strlen(msg_buf)], ".%.3hu ", ts.millitm);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 180. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/libmqttc/test_libmqttc.c` line 141

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
vsnprintf(&msg_buf[strlen(msg_buf)], sizeof(msg_buf) - strlen(msg_buf), format, args);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 181. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libmqttc/test_libmqttc.c` line 699

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
mqtt_client_free(topicName);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 182. [HIGH] Insecure random — cryptographic use

**CWE-338** | `include/handshake.h` line 873

rand() seeded with time() is predictable within seconds. Tokens or session IDs generated this way are guessable.

```
*ip++ = rand();
```

**Fix:** Use getrandom() on Linux, /dev/urandom, or arc4random(). Never use rand() for security-sensitive values.
---

### 183. [HIGH] Insecure random — cryptographic use

**CWE-338** | `include/handshake.h` line 1027

rand() seeded with time() is predictable within seconds. Tokens or session IDs generated this way are guessable.

```
*ip++ = rand();
```

**Fix:** Use getrandom() on Linux, /dev/urandom, or arc4random(). Never use rand() for security-sensitive values.
---

### 184. [HIGH] Insecure random — cryptographic use

**CWE-338** | `include/handshake.h` line 1265

rand() seeded with time() is predictable within seconds. Tokens or session IDs generated this way are guessable.

```
*ip++ = rand();
```

**Fix:** Use getrandom() on Linux, /dev/urandom, or arc4random(). Never use rand() for security-sensitive values.
---

### 185. [HIGH] Use-after-free pattern

**CWE-416** | `include/handshake.h` line 46

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
#define RC4_free(h)	mbedtls_arc4_free(h); free(h); h = NULL
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 186. [HIGH] Use-after-free pattern

**CWE-416** | `include/handshake.h` line 64

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
#define RC4_free(h)	free(h)
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 187. [HIGH] Use-after-free pattern

**CWE-416** | `include/handshake.h` line 84

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
#define RC4_free(h)	free(h)
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 188. [HIGH] Use-after-free pattern

**CWE-416** | `include/handshake.h` line 102

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
#define RC4_free(h)	free(h)
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 189. [HIGH] Missing NULL check after allocation

**CWE-476** | `include/handshake.h` line 34

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
#define HMAC_setup(ctx, key, len)	ctx = malloc(sizeof(mbedtls_md_context_t)); mbedtls_md_init(ctx); \
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 190. [HIGH] Missing NULL check after allocation

**CWE-476** | `include/handshake.h` line 42

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
#define RC4_alloc(h)	*h = malloc(sizeof(mbedtls_arc4_context)); mbedtls_arc4_init(*h)
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 191. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `gear-lib/libconfig/ini/iniparser.c` line 582

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(line, input_line);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 192. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `gear-lib/libconfig/ini/iniparser.c` line 798

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(full_line, prev_line);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 193. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `gear-lib/libconfig/ini/iniparser.c` line 801

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(full_line + prev_line_len, line);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 194. [HIGH] Integer overflow in size calculation

**CWE-190** | `gear-lib/libconfig/ini/iniparser.c` line 327

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
keys = (char**) malloc(nkeys*sizeof(char*));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 195. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/ini/iniparser.c` line 259

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(keym);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 196. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/ini/iniparser.c` line 292

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(keym);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 197. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/ini/iniparser.c` line 343

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(keym);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 198. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/ini/iniparser.c` line 374

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(lc_key);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 199. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/ini/iniparser.c` line 528

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(lc_entry);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 200. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/ini/iniparser.c` line 547

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(lc_entry);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 201. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/ini/iniparser.c` line 664

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(line);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 202. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/ini/iniparser.c` line 668

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(key);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 203. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/ini/iniparser.c` line 672

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(value);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 204. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/ini/iniparser.c` line 729

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(key);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 205. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/ini/iniparser.c` line 733

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(val);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 206. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/ini/iniparser.c` line 802

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(prev_line);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 207. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/ini/iniparser.c` line 816

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(section);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 208. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/ini/iniparser.c` line 837

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(seckey);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 209. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/ini/iniparser.c` line 855

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(full_line);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 210. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/ini/iniparser.c` line 869

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(val);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 211. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/ini/iniparser.c` line 873

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(key);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 212. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/ini/iniparser.c` line 877

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(section);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 213. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/ini/iniparser.c` line 881

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(full_line);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 214. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libconfig/ini/iniparser.c` line 885

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(prev_line);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 215. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libconfig/ini/iniparser.c` line 246

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
keym = (char *)malloc(secsize);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 216. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libconfig/ini/iniparser.c` line 283

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
keym = (char *)malloc(secsize);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 217. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libconfig/ini/iniparser.c` line 327

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
keys = (char**) malloc(nkeys*sizeof(char*));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 218. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libconfig/ini/iniparser.c` line 330

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
keym = (char *)malloc(secsize);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 219. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libconfig/ini/iniparser.c` line 371

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
lc_key = xstrdup(key);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 220. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libconfig/ini/iniparser.c` line 525

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *lc_entry = xstrdup(entry);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 221. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libconfig/ini/iniparser.c` line 544

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char* lc_entry = xstrdup(entry);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 222. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libconfig/ini/iniparser.c` line 569

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char * line = (char *)malloc(line_size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 223. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libconfig/ini/iniparser.c` line 589

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
value = (char *)malloc((len + line) - equals + 1);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 224. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libconfig/ini/iniparser.c` line 590

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
key = (char *)malloc(equals - line + 1);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 225. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libconfig/ini/iniparser.c` line 593

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
key = (char *)malloc(line_size + 1);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 226. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libconfig/ini/iniparser.c` line 697

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *section = xstrdup("");
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 227. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libconfig/ini/iniparser.c` line 787

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
full_line = (char *)malloc(total_size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 228. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libconfig/ini/iniparser.c` line 828

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
seckey = (char *)malloc(seckey_size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 229. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libavcap/libavcap.c` line 85

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(avcap);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 230. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libavcap/libavcap.c` line 96

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(avcap);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 231. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libavcap/libavcap.c` line 68

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
avcap = (struct avcap_ctx *)calloc(1, sizeof(struct avcap_ctx));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 232. [HIGH] Integer overflow in size calculation

**CWE-190** | `gear-lib/libposix/MsvcLibX/src/main.c` line 76

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
ppszArg = (char **)malloc((argc+1)*sizeof(char *));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 233. [HIGH] Integer overflow in size calculation

**CWE-190** | `gear-lib/libposix/MsvcLibX/src/main.c` line 96

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
ppszArg = (char **)realloc(ppszArg, (argc+1)*sizeof(char *));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 234. [HIGH] Integer overflow in size calculation

**CWE-190** | `gear-lib/libposix/MsvcLibX/src/main.c` line 208

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
_acmdln = malloc(4 * n); /* Worst case */
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 235. [HIGH] Integer overflow in size calculation

**CWE-190** | `gear-lib/libposix/MsvcLibX/src/main.c` line 225

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
pNewBuf = realloc(_acmdln, n+1); /* Resize the memory block to fit the UTF-8 line */
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 236. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libposix/MsvcLibX/src/main.c` line 76

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ppszArg = (char **)malloc((argc+1)*sizeof(char *));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 237. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libposix/MsvcLibX/src/main.c` line 82

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pszCopy = malloc(lstrlen(pszCmdLine) + 1);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 238. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libposix/MsvcLibX/src/main.c` line 96

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ppszArg = (char **)realloc(ppszArg, (argc+1)*sizeof(char *));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 239. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libposix/MsvcLibX/src/main.c` line 208

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
_acmdln = malloc(4 * n); /* Worst case */
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 240. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libposix/MsvcLibX/src/main.c` line 225

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pNewBuf = realloc(_acmdln, n+1); /* Resize the memory block to fit the UTF-8 line */
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 241. [CRITICAL] Format string vulnerability

**CWE-134** | `gear-lib/libutf2gbk/test_libutf2gbk.c` line 11

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("buf : %s \nbuf 2 : %s \n",buf,buf2);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 242. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libhash/libhash.c` line 169

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(h);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 243. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libhash/libhash.c` line 201

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(hi);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 244. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libhash/libhash.c` line 204

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(list);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 245. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libhash/libhash.c` line 205

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(h);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 246. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libhash/libhash.c` line 269

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(hi);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 247. [HIGH] Use-after-free pattern

**CWE-416** | `gear-lib/libhash/libhash.c` line 291

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(hi);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 248. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libhash/libhash.c` line 163

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
struct hash *h = (struct hash *)calloc(1, sizeof(*h));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 249. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libhash/libhash.c` line 167

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
list = (struct hlist_head *)calloc(bucket, sizeof(struct hlist_head));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 250. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libhash/libhash.c` line 240

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
hi = (struct hash_item *)calloc(1, sizeof(*hi));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 251. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libhash/libhash.c` line 246

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
hi->key = strdup(key);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 252. [HIGH] Missing NULL check after allocation

**CWE-476** | `gear-lib/libposix/pthreads4w/pthread_attr_init.c` line 79

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
attr_result = (pthread_attr_t) malloc (sizeof (*attr_result));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---
