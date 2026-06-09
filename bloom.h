#ifndef BLOOM_H
#define BLOOM_H

#define BLOOM_SIZE 1000003

typedef struct {
    unsigned char *bit_array;
} BloomFilter;

void bloom_init(BloomFilter *bf);

unsigned int hash1(char *str);
unsigned int hash2(char *str);

void bloom_add(BloomFilter *bf, char *item);

int bloom_check(BloomFilter *bf, char *item);

void bloom_free(BloomFilter *bf);

#endif