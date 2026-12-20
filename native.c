// Thin Linux bindings to libsodium, libcurl and file-descriptor operations.
#include <lean/lean.h>
#include <sodium.h>
#include <curl/curl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

typedef lean_object *obj;
#define ptr lean_sarray_cptr
#define len lean_sarray_size
#define str lean_string_cstr
#define ok lean_io_result_mk_ok
#define unit ok(lean_box(0))
#define fail(msg) lean_io_result_mk_error(lean_mk_io_user_error(lean_mk_string(msg)))
static obj bytes(size_t n) { return lean_alloc_sarray(1, n, n); }

obj gw_init(void) {
    if (sodium_init() < 0 || curl_global_init(CURL_GLOBAL_DEFAULT))
        return fail("runtime initialization failed");
    return unit;
}
obj gw_random(uint16_t n) {
    obj r = bytes(n);
    randombytes_buf(ptr(r), n);
    return ok(r);
}
obj gw_hash(obj x) {
    obj r = bytes(32);
    crypto_hash_sha256(ptr(r), ptr(x), len(x));
    return r;
}
obj gw_hmac(obj k, obj x) {
    obj r = bytes(32);
    crypto_auth_hmacsha256_state s;
    crypto_auth_hmacsha256_init(&s, ptr(k), len(k));
    crypto_auth_hmacsha256_update(&s, ptr(x), len(x));
    crypto_auth_hmacsha256_final(&s, ptr(r));
    sodium_memzero(&s, sizeof s);
    return r;
}
obj gw_derive(obj k, obj info) {
    obj r = bytes(32);
    unsigned char prk[32];
    crypto_kdf_hkdf_sha256_extract(prk, NULL, 0, ptr(k), len(k));
    crypto_kdf_hkdf_sha256_expand(ptr(r), 32, str(info), lean_string_size(info)-1, prk);
    sodium_memzero(prk, sizeof prk);
    return r;
}
uint8_t gw_equal(obj a, obj b) {
    return len(a) == len(b) && sodium_memcmp(ptr(a), ptr(b), len(a)) == 0;
}
static int variant(uint8_t url) {
    return url ? sodium_base64_VARIANT_URLSAFE_NO_PADDING : sodium_base64_VARIANT_ORIGINAL;
}
obj gw_encode(obj b, uint8_t url) {
    size_t n = sodium_base64_encoded_len(len(b), variant(url));
    char *buf = malloc(n);
    if (!buf) abort();
    sodium_bin2base64(buf, n, ptr(b), len(b), variant(url));
    obj r = lean_mk_string(buf);
    sodium_memzero(buf, n);
    free(buf);
    return r;
}
obj gw_decode(obj s, uint8_t url) {
    size_t n = lean_string_size(s)-1, used = 0;
    obj r = bytes(n);
    if (sodium_base642bin(ptr(r), n, str(s), n, NULL, &used, NULL, variant(url))) used = 0;
    lean_sarray_set_size(r, used);
    return r;
}
obj gw_seal(obj key, obj nonce, obj aad, obj msg) {
    if (len(key)!=32 || len(nonce)!=24) return fail("invalid vault parameters");
    obj r = bytes(len(msg)+16);
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(ptr(r), NULL, ptr(msg), len(msg),
            ptr(aad), len(aad), NULL, ptr(nonce), ptr(key))) {
        lean_dec(r); return fail("cannot seal vault");
    }
    return ok(r);
}
obj gw_open(obj key, obj nonce, obj aad, obj msg) {
    if (len(key)!=32 || len(nonce)!=24 || len(msg)<16) return fail("invalid vault");
    obj r = bytes(len(msg)-16);
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(ptr(r), NULL, NULL, ptr(msg), len(msg),
            ptr(aad), len(aad), ptr(nonce), ptr(key))) {
        lean_dec(r); return fail("cannot authenticate vault");
    }
    return ok(r);
}

obj gw_secret(obj path) {
    int fd = open(str(path), O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    struct stat st;
    if (fd < 0) return fail("cannot open private file");
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || (st.st_mode & 0077) ||
        st.st_size <= 0 || st.st_size > 16777216) {
        close(fd); return fail("expected a nonempty private regular file (0600 or 0400)");
    }
    obj b = bytes(st.st_size);
    ssize_t n = read(fd, ptr(b), st.st_size);
    close(fd);
    if (n != st.st_size) { lean_dec(b); return fail("short private file read"); }
    return ok(b);
}

// Single gateway process owns the advisory lock until exit.
obj gw_lock(obj dir) {
    if (mkdir(str(dir),0700) && errno != EEXIST) return fail("cannot create vault directory");
    int d = open(str(dir), O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_RDONLY);
    struct stat st;
    if (d < 0) return fail("cannot open vault directory");
    if (fstat(d, &st) || (st.st_mode & 0077) || st.st_uid != geteuid()) {
        close(d); return fail("vault directory must be private and owned by this user");
    }
    int fd = openat(d,"vault.lock",O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600);
    close(d);
    if (fd < 0) return fail("cannot open vault lock");
    if (flock(fd,LOCK_EX|LOCK_NB)) { close(fd); return fail("vault already in use"); }
    return unit;
}
obj gw_save(obj dir, obj b) {
    int d = open(str(dir), O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_RDONLY);
    if (d < 0) return fail("cannot open vault directory");
    const char *tmp = "state.sealed.tmp";
    unlinkat(d,tmp,0);
    int fd = openat(d,tmp,O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC,0600);
    if (fd < 0) { close(d); return fail("cannot create vault"); }
    int bad = write(fd,ptr(b),len(b)) != (ssize_t)len(b) || fsync(fd);
    if (close(fd) || bad || renameat(d,tmp,d,"state.sealed") || fsync(d)) {
        unlinkat(d,tmp,0); close(d); return fail("cannot persist vault");
    }
    close(d);
    return unit;
}

struct buffer { size_t used, cap; unsigned char *data; };
static size_t collect(char *chunk, size_t size, size_t n, void *ctx) {
    struct buffer *b = ctx;
    size_t added = size*n;
    if (added > 8388608-b->used) return 0;
    size_t need = b->used+added;
    if (need > b->cap) {
        size_t cap = need+16384;
        void *next = realloc(b->data, cap);
        if (!next) return 0;
        b->cap = cap;
        b->data = next;
    }
    if (added) memcpy(b->data+b->used, chunk, added);
    b->used += added;
    return added;
}

// One bounded HTTP/1.1 response including its headers. Never follow redirects.
obj gw_http(obj url, obj method, obj headers, obj body, uint32_t timeout) {
    CURL *c = curl_easy_init();
    struct curl_slist *list = NULL;
    struct buffer buf = {0};
    char *lines = strdup(str(headers)), *rest = lines;
    obj result = NULL;
    if (!c || !lines) goto done;
    for (char *line; (line = strsep(&rest, "\n")); ) {
        if (!*line) continue;
        struct curl_slist *next = curl_slist_append(list,line);
        if (!next) goto done;
        list = next;
    }
#define set(k,v) do { if (curl_easy_setopt(c,CURLOPT_##k,v)) goto done; } while (0)
    set(URL,str(url));
    set(PROTOCOLS_STR,"http,https");
    set(PROXY,"");
    set(NOSIGNAL,1L);
    set(HTTP_VERSION,(long)CURL_HTTP_VERSION_1_1);
    set(CONNECTTIMEOUT,10L);
    set(TIMEOUT,(long)timeout);
    set(HEADER,1L);
    set(HTTPHEADER,list);
    if (!strcmp(str(method),"POST")) {
        set(POSTFIELDSIZE,(long)lean_string_size(body)-1);
        set(POSTFIELDS,str(body));
    }
    set(CUSTOMREQUEST,str(method));
    set(WRITEFUNCTION,collect);
    set(WRITEDATA,&buf);
    if (!curl_easy_perform(c) && buf.used) {
        obj b = bytes(buf.used);
        memcpy(ptr(b),buf.data,buf.used);
        result = ok(b);
    }
done:
    if (c) curl_easy_cleanup(c);
    curl_slist_free_all(list);
    if (lines) sodium_memzero(lines,lean_string_size(headers)-1);
    free(lines);
    if (buf.data) sodium_memzero(buf.data,buf.used);
    free(buf.data);
    return result ? result : fail("upstream transport failed");
}
