#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <time.h>
#include <windows.h>
#include <psapi.h>

#define MAX_LINE 20000
#define NUM_TREES 50
#define SAMPLE_SIZE 256

// =========================================
// RANDOM FLOAT
// =========================================

double random_double(double min,
                     double max) {

    return min +

           ((double)rand() / RAND_MAX)

           * (max - min);
}

// =========================================
// NORMALIZE VALUE
// =========================================

double normalize(double value,
                 double max_val) {

    if(max_val == 0)
        return 0;

    return value / max_val;
}

int main() {

    srand(time(NULL));

    FILE *fp = fopen("dataset.csv", "r");

    if(fp == NULL) {

        printf("ERROR: dataset.csv not found!\n");

        return 1;
    }

    printf("Dataset opened successfully.\n");

    char line[MAX_LINE];

    // SKIP HEADER
    fgets(line, MAX_LINE, fp);

    // =========================================
    // VARIABLES
    // =========================================

    int row_count = 0;

    int TP = 0;
    int TN = 0;
    int FP = 0;
    int FN = 0;

    int anomaly_count = 0;
    int recent_anomalies = 0;

    clock_t start, end;

    start = clock();

    // RESOURCE TRACKING
    PROCESS_MEMORY_COUNTERS memCounter;

    // =========================================
    // READ DATASET
    // =========================================

    while(fgets(line, MAX_LINE, fp)) {

        row_count++;

        char *token;

        char columns[100][200];

        int column = 0;

        token = strtok(line, ",");

        while(token != NULL &&
              column < 100) {

            strcpy(columns[column],
                   token);

            token = strtok(NULL, ",");

            column++;
        }

        if(column < 53)
            continue;

        // =========================================
        // FEATURES
        // =========================================

        double flow_duration =
            strtod(columns[1], NULL);

        double flow_bytes_sec =
            strtod(columns[14], NULL);

        double flow_packets_sec =
            strtod(columns[15], NULL);

        double avg_packet_size =
            strtod(columns[52], NULL);
        // TIMING
double flow_iat_mean =
    strtod(columns[16], NULL);

double flow_iat_std =
    strtod(columns[17], NULL);

// PACKET STABILITY
double packet_len_std =
    strtod(columns[41], NULL);

// TCP FLAGS
double syn_flag =
    strtod(columns[45], NULL);

double ack_flag =
    strtod(columns[48], NULL);

        double total_fwd =
            strtod(columns[2], NULL);

        double total_bwd =
            strtod(columns[3], NULL);

        // INVALID CHECKS
        if(isnan(flow_bytes_sec) ||
           isinf(flow_bytes_sec))
            continue;

        if(isnan(flow_packets_sec) ||
           isinf(flow_packets_sec))
            continue;

        // =========================================
        // LOG NORMALIZATION
        // =========================================

        double n1 =
            log(1 + flow_duration);

        double n2 =
            log(1 + flow_bytes_sec);

        double n3 =
            log(1 + flow_packets_sec);

        double n4 =
            avg_packet_size / 1500.0;
        double n5 =
    log(1 + flow_iat_mean);

double n6 =
    log(1 + flow_iat_std);

double n7 =
    packet_len_std / 1000.0;

        double flow_balance =

            fabs(total_fwd -
                 total_bwd)

            /

            (total_fwd +
             total_bwd + 1);

        // =========================================
        // RRCF-STYLE ANOMALY SCORE
        // =========================================

        // =========================================
// IMPROVED RRCF ANOMALY SCORE
// =========================================

double anomaly_score = 0;

for(int t = 0;
    t < NUM_TREES;
    t++) {

    double score = 0;

    // RANDOM CUTS
    double cut1 =
        random_double(4, 10);

    double cut2 =
        random_double(3, 9);

    double cut3 =
        random_double(2, 8);

    // FLOW INTENSITY
    if(n1 > cut1)
        score += 1.5;

    if(n2 > cut2)
        score += 2.0;

    if(n3 > cut3)
        score += 2.5;

    // FLOW STABILITY
    // FLOW STABILITY
score +=
    (flow_balance * 2.0);

score +=
    (n5 * 0.5);

score +=
    (n6 * 0.5);

score +=
    (n7 * 1.0);

// TCP BEHAVIOR
score +=
    (syn_flag * 5.0);

score +=
    (ack_flag * 0.3);

// PACKET SIZE
score +=
    (n4 * 0.8);
    // STOCHASTICITY
    score +=
        random_double(0, 0.5);

    anomaly_score += score;
}

anomaly_score /= NUM_TREES;

for(int t = 0;
    t < NUM_TREES;
    t++) {

    // RANDOM CUTS
    double cut1 =
        random_double(4, 12);

    double cut2 =
        random_double(4, 12);

    double cut3 =
        random_double(2, 10);

    double score = 0;

    // TRAFFIC VOLUME
    if(n1 > cut1)
        score += 2.0;

    // BANDWIDTH
    if(n2 > cut2)
        score += 3.0;

    // PACKET RATE
    if(n3 > cut3)
        score += 4.0;

    // FLOW IMBALANCE
    score +=
        (flow_balance * 6.0);

    // PACKET SIZE
    score +=
        (n4 * 2.5);

    // RANDOM PERTURBATION
    score +=
        random_double(0, 1);

    anomaly_score += score;
}

// AVERAGE SCORE
anomaly_score /=
    NUM_TREES;
       

        // =========================================
        // LABEL
        // =========================================

        char *label =
            columns[column - 1];

        int actual_attack =

            strstr(label,
                   "BENIGN")

            == NULL;

        // =========================================
        // FINAL DECISION
        // =========================================

        int predicted_attack = 0;

// =========================================
// TEMPORAL ANOMALY ACCUMULATION
// =========================================

// =========================================
// STRONG ANOMALY DETECTION
// =========================================

if(anomaly_score > 8.5) {

    recent_anomalies += 2;

    anomaly_count++;
}

else if(anomaly_score > 8.0) {

    recent_anomalies += 1;
}

// =========================================
// FASTER DECAY
// =========================================

if(recent_anomalies > 0) {

    recent_anomalies--;
}

// =========================================
// FINAL DECISION
// =========================================

if(recent_anomalies >= 3) {

    predicted_attack = 1;
}
        // =========================================
        // CONFUSION MATRIX
        // =========================================

        if(actual_attack &&
           predicted_attack) {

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
        if(row_count <= 10) {

            printf("\nROW %d\n",
                   row_count);

            printf("Anomaly Score : %.4f\n",
                   anomaly_score);

            printf("Actual        : %s\n",
                   actual_attack ?
                   "ATTACK" : "BENIGN");

            printf("Prediction    : %s\n",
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

        ((double)(TP + TN)
         / total) * 100;

    double precision =

        (TP + FP) == 0 ?

        0 :

        ((double)TP
         / (TP + FP));

    double recall =

        (TP + FN) == 0 ?

        0 :

        ((double)TP
         / (TP + FN));

    double f1 =

        (precision + recall)
        == 0 ?

        0 :

        (2 * precision *
         recall)

        /

        (precision + recall);

    // =========================================
    // CPU TIME
    // =========================================

    double cpu_time =

        ((double)(end - start))

        / CLOCKS_PER_SEC;

    // =========================================
    // MEMORY USAGE
    // =========================================

    GetProcessMemoryInfo(

        GetCurrentProcess(),

        &memCounter,

        sizeof(memCounter)
    );

    SIZE_T memory =

        memCounter
        .WorkingSetSize

        / 1024;

    // =========================================
    // FINAL RESULTS
    // =========================================

    printf("\n==================================");

    printf("\nRRCF IDS RESULTS");

    printf("\n==================================\n");

    printf("Rows Processed : %d\n",
           row_count);

    printf("Anomalies      : %d\n",
           anomaly_count);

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

    return 0;
}