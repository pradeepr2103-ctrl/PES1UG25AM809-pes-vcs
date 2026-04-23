// object.c — Content-addressable object store
//
// Every piece of data (file contents, directory listings, commits) is stored
// as an "object" named by its SHA-256 hash. Objects are stored under
// .pes/objects/XX/YYYYYY... where XX is the first two hex characters of the
// hash (directory sharding).
//
// PROVIDED functions: compute_hash, object_path, object_exists, hash_to_hex, hex_to_hash
// TODO functions:     object_write, object_read
#include "pes.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <openssl/evp.h>

// ─── PROVIDED ───────────────────────────────────────────────────────────

void hash_to_hex(const ObjectID *id, char *hex_out) {
    for (int i = 0; i < HASH_SIZE; i++) {
        sprintf(hex_out + i * 2, "%02x", id->hash[i]);
    }
    hex_out[HASH_HEX_SIZE] = '\0';
}

int hex_to_hash(const char *hex, ObjectID *id_out) {
    if (strlen(hex) < HASH_HEX_SIZE) return -1;
    for (int i = 0; i < HASH_SIZE; i++) {
        unsigned int byte;
        if (sscanf(hex + i * 2, "%2x", &byte) != 1) return -1;
        id_out->hash[i] = (uint8_t)byte;
    }
    return 0;
}

void compute_hash(const void *data, size_t len, ObjectID *id_out) {
    unsigned int hash_len;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
    EVP_DigestUpdate(ctx, data, len);
    EVP_DigestFinal_ex(ctx, id_out->hash, &hash_len);
    EVP_MD_CTX_free(ctx);
}

// Get the filesystem path where an object should be stored.
// Format: .pes/objects/XX/YYYYYYYY...
// The first 2 hex chars form the shard directory; the rest is the filename.
void object_path(const ObjectID *id, char *path_out, size_t path_size) {
    char hex[HASH_HEX_SIZE + 1];
    hash_to_hex(id, hex);
    snprintf(path_out, path_size, "%s/%.2s/%s", OBJECTS_DIR, hex, hex + 2);
}

int object_exists(const ObjectID *id) {
    char path[512];
    object_path(id, path, sizeof(path));
    return access(path, F_OK) == 0;
}

// ─── TODO: Implement these ──────────────────────────────────────────────────

// Write an object to the store.
int object_write(ObjectType type, const void *data, size_t len, ObjectID *id_out) {
    const char *type_str;
    
    // Step 1: Determine type string
    switch (type) {
        case OBJ_BLOB:
            type_str = "blob";
            break;
        case OBJ_TREE:
            type_str = "tree";
            break;
        case OBJ_COMMIT:
            type_str = "commit";
            break;
        default:
            return -1;
    }
    
    // Step 1: Build the header
    char header[256];
    int header_len = snprintf(header, sizeof(header), "%s %zu", type_str, len);
    if (header_len < 0 || header_len >= (int)sizeof(header)) {
        return -1;
    }
    
    // Step 2: Build the full object (header + null byte + data)
    size_t full_len = header_len + 1 + len;
    void *full_object = malloc(full_len);
    if (!full_object) return -1;
    
    memcpy(full_object, header, header_len);
    ((char *)full_object)[header_len] = '\0';
    memcpy((char *)full_object + header_len + 1, data, len);
    
    // Step 2: Compute SHA-256 hash of the FULL object
    compute_hash(full_object, full_len, id_out);
    
    // Step 3: Check if object already exists (deduplication)
    if (object_exists(id_out)) {
        free(full_object);
        return 0;
    }
    
    // Step 4: Create shard directory if needed
    char shard_dir[512];
    char hex[HASH_HEX_SIZE + 1];
    hash_to_hex(id_out, hex);
    snprintf(shard_dir, sizeof(shard_dir), "%s/%.2s", OBJECTS_DIR, hex);
    
    if (mkdir(shard_dir, 0755) == -1 && errno != EEXIST) {
        free(full_object);
        return -1;
    }
    
    // Step 5: Write to temporary file
    char temp_path[512];
    snprintf(temp_path, sizeof(temp_path), "%s/%.2s/.tmp_%s", OBJECTS_DIR, hex, hex + 2);
    
    int fd = open(temp_path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd == -1) {
        free(full_object);
        return -1;
    }
    
    if (write(fd, full_object, full_len) != (ssize_t)full_len) {
        close(fd);
        unlink(temp_path);
        free(full_object);
        return -1;
    }
    
    // Step 6: fsync the temporary file
    if (fsync(fd) == -1) {
        close(fd);
        unlink(temp_path);
        free(full_object);
        return -1;
    }
    
    close(fd);
    
    // Step 7: Atomically rename temp file to final path
    char final_path[512];
    object_path(id_out, final_path, sizeof(final_path));
    
    if (rename(temp_path, final_path) == -1) {
        unlink(temp_path);
        free(full_object);
        return -1;
    }
    
    // Step 8: fsync the shard directory to persist the rename
    int dir_fd = open(shard_dir, O_RDONLY);
    if (dir_fd != -1) {
        fsync(dir_fd);
        close(dir_fd);
    }
    
    free(full_object);
    return 0;
}

// Read an object from the store.
int object_read(const ObjectID *id, ObjectType *type_out, void **data_out, size_t *len_out) {
    char path[512];
    object_path(id, path, sizeof(path));
    
    // Step 1: Open and read the entire file
    FILE *f = fopen(path, "rb");
    if (!f) {
        return -1;
    }
    
    // Get file size
    fseek(f, 0, SEEK_END);
    size_t file_size = ftell(f);
    fseek(f, 0, SEEK_SET);
    
    // Read entire file into memory
    void *file_contents = malloc(file_size);
    if (!file_contents) {
        fclose(f);
        return -1;
    }
    
    if (fread(file_contents, 1, file_size, f) != file_size) {
        free(file_contents);
        fclose(f);
        return -1;
    }
    
    fclose(f);
    
    // Step 3: Verify integrity - recompute hash
    ObjectID computed_id;
    compute_hash(file_contents, file_size, &computed_id);
    
    // Step 4: Compare computed hash with expected hash
    if (memcmp(computed_id.hash, id->hash, HASH_SIZE) != 0) {
        free(file_contents);
        return -1;
    }
    
    // Step 3: Parse the header to extract type and size
    // Header format: "<type> <size>\0"
    char *null_pos = (char *)memchr(file_contents, '\0', file_size);
    if (!null_pos) {
        free(file_contents);
        return -1;
    }
    
    size_t header_len = null_pos - (char *)file_contents;
    char header[256];
    memcpy(header, file_contents, header_len);
    header[header_len] = '\0';
    
    // Parse type and size from header
    char type_str[32];
    size_t data_len;
    if (sscanf(header, "%31s %zu", type_str, &data_len) != 2) {
        free(file_contents);
        return -1;
    }
    
    // Step 5: Set type_out
    if (strncmp(type_str, "blob", 4) == 0) {
        *type_out = OBJ_BLOB;
    } else if (strncmp(type_str, "tree", 4) == 0) {
        *type_out = OBJ_TREE;
    } else if (strncmp(type_str, "commit", 6) == 0) {
        *type_out = OBJ_COMMIT;
    } else {
        free(file_contents);
        return -1;
    }
    
    // Step 6: Extract and return the data portion
    size_t data_start = header_len + 1;  // +1 to skip the '\0'
    size_t actual_data_len = file_size - data_start;
    
    if (actual_data_len != data_len) {
        free(file_contents);
        return -1;
    }
    
    void *data_copy = malloc(data_len);
    if (!data_copy) {
        free(file_contents);
        return -1;
    }
    
    memcpy(data_copy, (char *)file_contents + data_start, data_len);
    *data_out = data_copy;
    *len_out = data_len;
    
    free(file_contents);
    return 0;
}
