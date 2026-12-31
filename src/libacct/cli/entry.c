#include "executor.h"

/* The standalone workspace adapter never supplies a force grant. */
int main(int argc, char **argv)
{
    return cli_main(argc, argv);
}
