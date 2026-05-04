/*
Assignment:
hillplayfair - Hill cipher followed by Playfair cipher

Author: <Sebastian Pasara>

Language: C, C++, or Rust (only)

To Compile:
  gcc  -O2 -std=c11   -o hillplayfair hillplayfair.c
  g++  -O2 -std=c++17 -o hillplayfair hillplayfair.cpp
  rustc -O hillplayfair.rs -o hillplayfair

To Execute (on Eustis):
  ./hillplayfair encrypt key.txt plain.txt keyword.txt

where:
  key.txt     = key matrix file
  plain.txt   = plaintext file
  keyword.txt = Playfair keyword file

Notes:
  - Input is text; process A-Z only (case-insensitive).
  - Tested on Eustis.

Class: CIS3360 - Security in Computing - Spring 2026

Instructor: Dr. Jie Lin

Due Date: February 18th 2026
*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#define MAX_SIZE 10000
#define MAX_DIM 9

// Hill cipher functions
void read_hill_key(const char *filename, int *n, int key[MAX_DIM][MAX_DIM]);
void read_plaintxt(const char *filename, char *text);
void prepro_txt(const char *raw, char *processed);
void pad_txt(char *text, int n);
void hill_encrypt(const char *plain, char *cipher, int n, int key[MAX_DIM][MAX_DIM]);
void print_matrix(int n, int key[MAX_DIM][MAX_DIM]);

// Playfair functions
void read_key(const char *filename, char *keyword);
void build_table(const char *keyword, char table[5][5]);
void prepro(const char *input, char *output);
void encrypt(const char *plain, char *cipher, char table[5][5]);
void position(char table[5][5], char c, int *row, int *col);
void print_table(char table[5][5]);


void print_wrap(const char *text, int width);

int main(int argc, char *argv[])
{
    if (argc != 5) {
        fprintf(stderr, "Usage: %s encrypt <keyfile> <plainfile> <keywordfile>\n", argv[0]);
        return 1;
    }

    if (strcmp(argv[1], "encrypt") != 0) {
        fprintf(stderr, "First argument must be 'encrypt'\n");
        return 1;
    }

    int n;
    int key[MAX_DIM][MAX_DIM];
    char raw_text[MAX_SIZE];
    char preprocessed[MAX_SIZE];
    char padded[MAX_SIZE];
    char hill_cipher[MAX_SIZE];
    char playfair_input[MAX_SIZE];
    char playfair_cipher[MAX_SIZE];
    char keyword[MAX_SIZE];
    char playfair_table[5][5];

    read_hill_key(argv[2], &n, key);

    read_plaintxt(argv[3], raw_text);

    prepro_txt(raw_text, preprocessed);

    strcpy(padded, preprocessed);
    pad_txt(padded, n);

    hill_encrypt(padded, hill_cipher, n, key);

    read_key(argv[4], keyword);

    build_table(keyword, playfair_table);

    prepro(hill_cipher, playfair_input);

    encrypt(playfair_input, playfair_cipher, playfair_table);

    // Output results
    printf("Mode:\n");
    printf("Encryption Mode\n\n");

    printf("Original Plaintext:\n");
    printf("%s", raw_text);

    int len = strlen(raw_text);
    if (len > 0 && raw_text[len-1] != '\n')
    {
        printf("\n");
    }
    printf("\n");

    printf("Preprocessed Plaintext:\n");
    print_wrap(preprocessed, 80);
    printf("\n");

    printf("Hill Cipher Key Dimension:\n");
    printf("%d\n\n", n);

    printf("Hill Cipher Key Matrix:\n");
    print_matrix(n, key);
    printf("\n");

    printf("Padded Hill Cipher Plaintext:\n");
    print_wrap(padded, 80);
    printf("\n");

    printf("Ciphertext after Hill Cipher:\n");
    print_wrap(hill_cipher, 80);
    printf("\n");

    printf("Playfair Keyword:\n");
    printf("%s\n\n", keyword);

    printf("Playfair Table:\n");
    print_table(playfair_table);
    printf("\n");

    printf("Ciphertext after Playfair:\n");
    print_wrap(playfair_cipher, 80);

    return 0;
}

void read_hill_key(const char *filename, int *n, int key[MAX_DIM][MAX_DIM])
{
    FILE *fp = fopen(filename, "r");
    if (!fp)
    {
        fprintf(stderr, "Error opening key file: %s\n", filename);
        exit(1);
    }

    fscanf(fp, "%d", n);
    for (int i = 0; i < *n; i++)
    {
        for (int j = 0; j < *n; j++)
        {
            fscanf(fp, "%d", &key[i][j]);
        }
    }

    fclose(fp);
}

void read_plaintxt(const char *filename, char *text)
{
    FILE *fp = fopen(filename, "r");
    if (!fp)
    {
        fprintf(stderr, "Error opening plaintext file: %s\n", filename);
        exit(1);
    }

    int idx = 0;
    int c;
    while ((c = fgetc(fp)) != EOF)
    {
        text[idx++] = c;
    }
    text[idx] = '\0';

    fclose(fp);
}

void prepro_txt(const char *raw, char *processed)
{
    int idx = 0;
    for (int i = 0; raw[i] != '\0'; i++)
    {
        if (isalpha(raw[i]))
        {
            processed[idx++] = toupper(raw[i]);
        }
    }
    processed[idx] = '\0';
}

void pad_txt(char *text, int n)
{
    int len = strlen(text);
    int remainder = len % n;
    if (remainder != 0)
    {
        int padding = n - remainder;
        for (int i = 0; i < padding; i++)
        {
            text[len + i] = 'X';
        }
        text[len + padding] = '\0';
    }
}

void hill_encrypt(const char *plain, char *cipher, int n, int key[MAX_DIM][MAX_DIM])
{
    int len = strlen(plain);
    int num_blocks = len / n;

    for (int b = 0; b < num_blocks; b++)
        {
        // Extract block
        int block[MAX_DIM];
        for (int i = 0; i < n; i++)
        {
            block[i] = plain[b * n + i] - 'A';
        }

        // Multiply key matrix
        int result[MAX_DIM];
        for (int i = 0; i < n; i++)
        {
            result[i] = 0;
            for (int j = 0; j < n; j++)
            {
                result[i] += key[i][j] * block[j];
            }
            result[i] = result[i] % 26;
            if (result[i] < 0) result[i] += 26;
        }

        // Store result
        for (int i = 0; i < n; i++)
        {
            cipher[b * n + i] = 'A' + result[i];
        }
    }
    cipher[len] = '\0';
}

void print_matrix(int n, int key[MAX_DIM][MAX_DIM])
{
    for (int i = 0; i < n; i++)
    {
        for (int j = 0; j < n; j++)
        {
            printf("%4d", key[i][j]);
        }
        printf("\n");
    }
}

void read_key(const char *filename, char *keyword)
{
    FILE *fp = fopen(filename, "r");
    if (!fp)
    {
        fprintf(stderr, "Error opening keyword file: %s\n", filename);
        exit(1);
    }

    int used[26] = {0};
    int idx = 0;
    int c;
    while ((c = fgetc(fp)) != EOF)
    {
        if (isalpha(c))
        {
            char upper = toupper(c);
            if (upper == 'J')
            {
                upper = 'I';
            }
            int letter_idx = upper - 'A';
            if (!used[letter_idx])
            {
                used[letter_idx] = 1;
                keyword[idx++] = upper;
            }
        }
    }
    keyword[idx] = '\0';

    fclose(fp);
}

void build_table(const char *keyword, char table[5][5])
{
    int used[26] = {0};
    int row = 0, col = 0;

    // Add keyword letters
    for (int i = 0; keyword[i] != '\0'; i++)
    {
        char c = keyword[i];
        if (c == 'J')
        {
            c = 'I';
        }

        int idx = c - 'A';
        if (!used[idx])
        {
            used[idx] = 1;
            if (c == 'I')
            {
                used['J' - 'A'] = 1;
            }

            table[row][col] = c;
            col++;

            if (col == 5)
            {
                col = 0;
                row++;
            }
        }
    }

    // Fill remaining
    for (char c = 'A'; c <= 'Z'; c++)
    {
        if (c == 'J') continue;

        int idx = c - 'A';
        if (!used[idx])
        {
            used[idx] = 1;
            table[row][col] = c;
            col++;

            if (col == 5)
            {
                col = 0;
                row++;
            }
        }
    }
}

void prepro(const char *input, char *output)
{
    int idx = 0;
    int i = 0;
    int len = strlen(input);

    while (i < len)
    {
        char c1 = input[i];
        if (c1 == 'J')
        {
            c1 = 'I';
        }
        if (i + 1 < len)
        {
            char c2 = input[i + 1];
            if (c2 == 'J')
            {
                c2 = 'I';
            }
            if (c1 == c2)
            {
                output[idx++] = c1;
                if (c1 == 'X')
                {
                    output[idx++] = 'Z';
                }
                else
                {
                    output[idx++] = 'X';
                }
                i++;
            }
            else
            {
                output[idx++] = c1;
                output[idx++] = c2;
                i += 2;
            }
        }
        else
        {
            output[idx++] = c1;
            if (c1 == 'Z')
            {
                output[idx++] = 'X';
            }
            else
            {
                output[idx++] = 'Z';
            }
            i++;
        }
    }

    output[idx] = '\0';
}

void encrypt(const char *plain, char *cipher, char table[5][5])
{
    int len = strlen(plain);
    int idx = 0;

    for (int i = 0; i < len; i += 2)
    {
        char a = plain[i];
        char b = plain[i + 1];

        int r1, c1, r2, c2;
        position(table, a, &r1, &c1);
        position(table, b, &r2, &c2);

        if (r1 == r2)
        {
            // Same row
            cipher[idx++] = table[r1][(c1 + 1) % 5];
            cipher[idx++] = table[r2][(c2 + 1) % 5];
        }
        else if (c1 == c2)
        {
            // Same column
            cipher[idx++] = table[(r1 + 1) % 5][c1];
            cipher[idx++] = table[(r2 + 1) % 5][c2];
        }
        else
        {
            cipher[idx++] = table[r1][c2];
            cipher[idx++] = table[r2][c1];
        }
    }

    cipher[idx] = '\0';
}

void position(char table[5][5], char c, int *row, int *col)
{
    if (c == 'J')
    {
        c = 'I';
    }
    for (int i = 0; i < 5; i++)
    {
        for (int j = 0; j < 5; j++)
        {
            if (table[i][j] == c)
            {
                *row = i;
                *col = j;
                return;
            }
        }
    }
}

void print_table(char table[5][5])
{
    for (int i = 0; i < 5; i++)
    {
        for (int j = 0; j < 5; j++)
        {
            printf("%c", table[i][j]);
            if (j < 4)
            {
                printf(" ");
            }
        }
        printf("\n");
    }
}

void print_wrap(const char *text, int width)
{
    int len = strlen(text);
    for (int i = 0; i < len; i += width)
    {
        int remaining = len - i;
        int to_print = (remaining < width) ? remaining : width;

        for (int j = 0; j < to_print; j++)
        {
            putchar(text[i + j]);
        }
        putchar('\n');
    }
}
