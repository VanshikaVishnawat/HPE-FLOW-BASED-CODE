#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bloom.h"

void bloom_init(BloomFilter *bf) {

    bf->bit_array =
        (unsigned char*)calloc(BLOOM_SIZE,
                               sizeof(unsigned char));

    if(bf->bit_array == NULL) {
        printf("Memory allocation failed!\n");
        exit(1);
    }
}

unsigned int hash1(char *str) {

    unsigned long hash = 5381;

    int c;

    while((c = *str++))
        hash = ((hash << 5) + hash) + c;

    return hash % BLOOM_SIZE;
}

unsigned int hash2(char *str) {

    unsigned long hash = 0;

    int c;

    while((c = *str++))
        hash = c + (hash << 6) + (hash << 16) - hash;

    return hash % BLOOM_SIZE;
}

void bloom_add(BloomFilter *bf, char *item) {

    bf->bit_array[hash1(item)] = 1;

    bf->bit_array[hash2(item)] = 1;
}

int bloom_check(BloomFilter *bf, char *item) {

    return bf->bit_array[hash1(item)] &&
           bf->bit_array[hash2(item)];
}

void bloom_free(BloomFilter *bf) {

    free(bf->bit_array);
    
}