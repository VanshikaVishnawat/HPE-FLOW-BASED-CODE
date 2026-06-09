#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <time.h>
#include <windows.h>
#include <psapi.h>

#define MAX_LINE 20000

int main() {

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
    // PAGE-HINKLEY PARAMETERS
    // =========================================

    int min_instances = 30;

    double delta = 0.0005;

    double threshold = 1.0;

    double alpha = 0.95;

    // =========================================
    // VARIABLES
    // =========================================

    double mean = 0.0;

    double cumulative_sum = 0.0;

    double min_cumulative_sum = 0.0;

    int drift_detected = 0;

    int row_count = 0;

    int drift_points = 0;
    int recent_drifts = 0;

    // CONFUSION MATRIX
    int TP = 0;
    int TN = 0;
    int FP = 0;
    int FN = 0;

    clock_t start, end;

    start = clock();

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
        if(column < 53)
            continue;

        // =========================================
        // FLOW-BASED FEATURES
        // =========================================

        // TRAFFIC RATE
        double flow_bytes_sec =
            strtod(columns[14], NULL);

        double flow_packets_sec =
            strtod(columns[15], NULL);

        // TIMING
        double flow_iat_mean =
            strtod(columns[16], NULL);

        double flow_iat_std =
            strtod(columns[17], NULL);

        // FLOW STRUCTURE
        double total_fwd =
            strtod(columns[2], NULL);

        double total_bwd =
            strtod(columns[3], NULL);

        // PACKET CHARACTERISTICS
        double packet_len_mean =
            strtod(columns[40], NULL);

        double packet_len_std =
            strtod(columns[41], NULL);

        // TCP FLAGS
        double syn_flag =
            strtod(columns[45], NULL);

        double ack_flag =
            strtod(columns[48], NULL);

        double psh_flag =
            strtod(columns[47], NULL);

        // FLOW RATIOS
        double down_up_ratio =
            strtod(columns[51], NULL);

        double avg_packet_size =
            strtod(columns[52], NULL);

        // =========================================
        // INVALID VALUE CHECKS
        // =========================================

        if(isinf(flow_bytes_sec) ||
           isnan(flow_bytes_sec))
            continue;

        if(isinf(flow_packets_sec) ||
           isnan(flow_packets_sec))
            continue;

        // =========================================
        // LOG NORMALIZATION
        // =========================================

        double n1 =
            log(1 + flow_bytes_sec);

        double n2 =
            log(1 + flow_packets_sec);

        double n3 =
            log(1 + flow_iat_mean);

        double n4 =
            log(1 + flow_iat_std);

        double n5 =
            packet_len_mean / 1500.0;

        double n6 =
            packet_len_std / 1000.0;

        double n7 =
            avg_packet_size / 1500.0;

        // =========================================
        // FLOW BALANCE
        // =========================================

        double flow_balance =

            fabs(total_fwd - total_bwd)

            /

            (total_fwd + total_bwd + 1);

        // =========================================
        // FINAL FLOW ANOMALY SCORE
        // =========================================

        double value =

    // TRAFFIC INTENSITY
    (1.5 * n1) +

    (2.0 * n2) +

    // TIMING INSTABILITY
    (1.0 * n3) +

    (1.0 * n4) +

    // PACKET STRUCTURE
    (1.0 * n5) +

    (0.5 * n6) +

    (0.5 * n7) +

    // TCP FLAGS (MOST IMPORTANT)
    (8.0 * syn_flag) +

    (3.0 * psh_flag) +

    // FLOW IMBALANCE
    (5.0 * flow_balance) +

    (3.0 * down_up_ratio);
        // FINAL INVALID CHECK
        if(isinf(value) || isnan(value))
            continue;

        // =========================================
        // LABEL
        // =========================================

        char *label =
            columns[column - 1];

        int actual_attack =
            strstr(label, "BENIGN") == NULL;

        // =========================================
        // UPDATE RUNNING MEAN
        // =========================================

        mean =

            alpha * mean +

            (1 - alpha) * value;

        // =========================================
        // PAGE-HINKLEY UPDATE
        // =========================================

        cumulative_sum +=

            value - mean - delta;

        // TRACK MINIMUM
        if(cumulative_sum <
           min_cumulative_sum) {

            min_cumulative_sum =
                cumulative_sum;
        }

        // =========================================
        // DRIFT DETECTION
        // =========================================

       drift_detected = 0;

if(row_count > min_instances &&

   (cumulative_sum -
    min_cumulative_sum)

   > threshold) {

    drift_points++;

    recent_drifts++;

    // RESET
    cumulative_sum = 0;

    min_cumulative_sum = 0;
}

// =========================================
// DECAY RECENT DRIFTS
// =========================================

if(recent_drifts > 0 &&
   row_count % 20 == 0) {

    recent_drifts--;
}

// =========================================
// FINAL DRIFT DECISION
// =========================================

if(recent_drifts >= 3) {

    drift_detected = 1;
}

        // =========================================
        // PREDICTION
        // =========================================

        int predicted_attack =
            drift_detected;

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

        // =========================================
        // DEBUG OUTPUT
        // =========================================

        if(row_count <= 10) {

            printf("\nROW %d\n",
                   row_count);

            printf("Anomaly Score : %.4f\n",
                   value);

            printf("Actual        : %s\n",
                   actual_attack ?
                   "ATTACK" : "BENIGN");

            printf("Prediction    : %s\n",
                   predicted_attack ?
                   "DRIFT" : "NORMAL");
        }
    }

    end = clock();

    fclose(fp);

    // =========================================
    // TOTAL SAMPLES
    // =========================================

    int total =

        TP + TN + FP + FN;

    if(total == 0) {

        printf("\nERROR: No valid rows processed!\n");

        return 1;
    }

    // =========================================
    // METRICS
    // =========================================

    double accuracy =

        ((double)(TP + TN) / total)

        * 100;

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

        (2 * precision * recall)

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

    PROCESS_MEMORY_COUNTERS memCounter;

    GetProcessMemoryInfo(

        GetCurrentProcess(),

        &memCounter,

        sizeof(memCounter)
    );

    SIZE_T memory =

        memCounter.WorkingSetSize / 1024;

    // =========================================
    // FINAL RESULTS
    // =========================================

    printf("\n==================================");

    printf("\nPAGE-HINKLEY RESULTS");

    printf("\n==================================\n");

    printf("Rows Processed : %d\n",
           row_count);

    printf("Drift Points   : %d\n",
           drift_points);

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