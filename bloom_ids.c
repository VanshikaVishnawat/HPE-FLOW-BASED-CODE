#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <windows.h>
#include <psapi.h>

#include "bloom.h"

#define MAX_LINE 20000

int main() {

    FILE *fp = fopen("dataset.csv", "r");

    if(fp == NULL) {
        printf("ERROR: dataset.csv not found!\n");
        return 1;
    }

    printf("Dataset opened successfully.\n");

    BloomFilter bf;

    bloom_init(&bf);

    char line[MAX_LINE];

    int TP = 0, TN = 0, FP = 0, FN = 0;

    int row_count = 0;

    clock_t start, end;

    start = clock();

    // SKIP HEADER
    fgets(line, MAX_LINE, fp);

    // =========================================
    // READ DATASET
    // =========================================

    while(fgets(line, MAX_LINE, fp)) {

        row_count++;

        char *token;

        char columns[100][200];

        int column = 0;

        token = strtok(line, ",");

        while(token != NULL && column < 100) {

            strcpy(columns[column], token);

            token = strtok(NULL, ",");

            column++;
        }

        // SAFETY CHECK
        if(column < 50)
            continue;

        // =========================================
        // SELECT FEATURES
        // =========================================

        char *dest_port        = columns[0];

        char *flow_duration    = columns[1];

        char *flow_bytes_sec   = columns[14];

        char *flow_packets_sec = columns[15];

        char *flow_iat_mean    = columns[16];

        char *packet_len_mean  = columns[40];

        char *syn_flag         = columns[45];

        char *ack_flag         = columns[48];

        // LABEL
        char *label = columns[column - 1];

        // =========================================
        // DISCRETIZATION
        // =========================================

        char bytes_category[20];

        if(atof(flow_bytes_sec) > 100000)
            strcpy(bytes_category, "HIGH");
        else
            strcpy(bytes_category, "LOW");

        char packets_category[20];

        if(atof(flow_packets_sec) > 1000)
            strcpy(packets_category, "HIGH");
        else
            strcpy(packets_category, "LOW");

        char iat_category[20];

        if(atof(flow_iat_mean) > 50000)
            strcpy(iat_category, "HIGH");
        else
            strcpy(iat_category, "LOW");

        // =========================================
        // CREATE SIGNATURE
        // =========================================

        char signature[1000];

        // =========================================
// FLOW DURATION CATEGORY
// =========================================

char duration_category[20];

double duration = atof(flow_duration);

if(duration > 1000000)
    strcpy(duration_category, "LONG");

else if(duration > 10000)
    strcpy(duration_category, "MEDIUM");

else
    strcpy(duration_category, "SHORT");

// =========================================
// PACKET LENGTH CATEGORY
// =========================================

char packet_category[20];

double pkt = atof(packet_len_mean);

if(pkt > 1000)
    strcpy(packet_category, "LARGE");

else if(pkt > 200)
    strcpy(packet_category, "MEDIUM");

else
    strcpy(packet_category, "SMALL");

// =========================================
// CREATE FINAL SIGNATURE
// =========================================

sprintf(signature,
        "%s_%s_%s_%s_%s_%s_%s_%s",

        dest_port,

        duration_category,

        bytes_category,

        packets_category,

        syn_flag,

        ack_flag,

        iat_category,

        packet_category);
        // =========================================
        // CHECK ACTUAL LABEL
        // =========================================

        int actual_attack =
            strstr(label, "BENIGN") == NULL;

        // =========================================
        // TRAINING PHASE
        // =========================================

        if(row_count <= 150000) {

            if(actual_attack) {

                bloom_add(&bf, signature);
            }

            continue;
        }

        // =========================================
        // TESTING PHASE
        // =========================================

        int predicted_attack =
            bloom_check(&bf, signature);

        // =========================================
        // CONFUSION MATRIX
        // =========================================

        if(actual_attack && predicted_attack) {

            TP++;
        }

        else if(!actual_attack &&
                !predicted_attack) {

            TN++;
        }

        else if(!actual_attack &&
                predicted_attack) {

            FP++;
        }

        else if(actual_attack &&
                !predicted_attack) {

            FN++;
        }

        // DEBUG
        if(row_count <= 150005) {

            printf("\nTEST ROW %d\n",
                   row_count);

            printf("Signature : %s\n",
                   signature);

            printf("Actual    : %s\n",
                   actual_attack ?
                   "ATTACK" : "BENIGN");

            printf("Prediction: %s\n",
                   predicted_attack ?
                   "ATTACK" : "BENIGN");
        }
    }

    end = clock();

    fclose(fp);

    // =========================================
    // METRICS
    // =========================================

    int total =
        TP + TN + FP + FN;

    double accuracy =
        ((double)(TP + TN) / total) * 100;

    double precision =
        (TP + FP) == 0 ?
        0 :
        ((double)TP / (TP + FP));

    double recall =
        (TP + FN) == 0 ?
        0 :
        ((double)TP / (TP + FN));

    double f1 =
        (precision + recall) == 0 ?
        0 :
        (2 * precision * recall) /
        (precision + recall);

    // =========================================
    // CPU TIME
    // =========================================

    double cpu_time =
        ((double)(end - start)) /
        CLOCKS_PER_SEC;

    // =========================================
    // MEMORY USAGE
    // =========================================

    PROCESS_MEMORY_COUNTERS memCounter;

    GetProcessMemoryInfo(
        GetCurrentProcess(),
        &memCounter,
        sizeof(memCounter)
    );

    SIZE_T memory =
        memCounter.WorkingSetSize / 1024;

    // =========================================
    // FINAL OUTPUT
    // =========================================

    printf("\n==================================");
    printf("\nFINAL RESULTS");
    printf("\n==================================\n");

    printf("Rows Processed : %d\n",
           row_count);

    printf("\nTP : %d", TP);

    printf("\nTN : %d", TN);

    printf("\nFP : %d", FP);

    printf("\nFN : %d\n", FN);

    printf("\nAccuracy  : %.2f%%",
           accuracy);

    printf("\nPrecision : %.4f",
           precision);

    printf("\nRecall    : %.4f",
           recall);

    printf("\nF1 Score  : %.4f\n",
           f1);

    printf("\nCPU Time Used : %.4f seconds",
           cpu_time);

    printf("\nMemory Usage  : %zu KB\n",
           memory);

    // =========================================
    // FREE MEMORY
    // =========================================

    bloom_free(&bf);

    return 0;
}