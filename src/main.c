#include "lab.h"

#include <getopt.h>
#include <stdlib.h>

static void print_usage(FILE *stream)
{
    (void)fprintf(stream, "Usage: myapp [-s] <capture>\n\n"
                  "  -s         print only the flow summary\n"
                  "  <capture>  a pcap file of Ethernet frames\n");
}

static bool read_file(const char *path, uint8_t **bytes, size_t *length)
{
    FILE *file;
    long end;
    size_t wanted;
    uint8_t *buffer;
    size_t got;
    file = fopen(path, "rb");
    if (file == NULL) {
        (void)fprintf(stderr, "error: cannot open '%s'\n", path);
        return false;
    }
    if (fseek(file, 0L, SEEK_END) != 0 || (end = ftell(file)) < 0L || // GCOVR_EXCL_BR_LINE
        fseek(file, 0L, SEEK_SET) != 0) {
        /* GCOVR_EXCL_START: failures of the file-positioning system calls are
         * difficult to trigger deterministically with a regular capture file. */
        (void)fprintf(stderr, "error: cannot read '%s'\n", path);
        (void)fclose(file);
        return false;
        /* GCOVR_EXCL_STOP */
    }
    wanted = (size_t)end;
    buffer = malloc(wanted == 0U ? 1U : wanted);
    if (buffer == NULL) { // GCOVR_EXCL_BR_LINE
        /* GCOVR_EXCL_START: allocation failure is explicitly out of scope. */
        (void)fprintf(stderr, "error: unable to allocate capture buffer\n");
        (void)fclose(file);
        return false;
        /* GCOVR_EXCL_STOP */
    }
    got = fread(buffer, 1U, wanted, file);
    if (got != wanted || ferror(file) != 0) { // GCOVR_EXCL_BR_LINE
        /* GCOVR_EXCL_START: short reads and stream errors are system-call
         * failures that cannot be injected portably through this interface. */
        (void)fprintf(stderr, "error: cannot read '%s'\n", path);
        free(buffer);
        (void)fclose(file);
        return false;
        /* GCOVR_EXCL_STOP */
    }
    (void)fclose(file);
    *bytes = buffer;
    *length = wanted;
    return true;
}

int run_program(int argc, char **argv)
{
    bool summary_only = false;
    int option;
    uint8_t *bytes = NULL;
    size_t length = 0U;
    bool valid;
    if (argc == 1) {
        print_usage(stdout);
        return 0;
    }
    opterr = 0;
    optind = 1;
    while ((option = getopt(argc, argv, "s")) != -1) {
        if (option == 's') {
            summary_only = true;
        } else {
            print_usage(stderr);
            return 1;
        }
    }
    if (optind + 1 != argc) {
        print_usage(stderr);
        return 1;
    }
    if (!read_file(argv[optind], &bytes, &length)) {
        return 2;
    }
    valid = report_capture(bytes, length, summary_only, stdout, stderr);
    free(bytes);
    return valid ? 0 : 2;
}

#ifdef TEST
int main_exclude(int argc, char **argv)
#else
int main(int argc, char **argv)
#endif
{
    return run_program(argc, argv);
}
