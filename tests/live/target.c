/* Deterministic victim process for live tests and smokes.
 * counter and health are volatile globals with known addresses via symbols.
 * PR_SET_PTRACER lets sibling processes (the baked trainer) touch our memory
 * under yama ptrace_scope=1 without sudo — a deliberate test-victim perk. */
#include <stdio.h>
#include <unistd.h>
#include <sys/prctl.h>

#ifndef PR_SET_PTRACER
#define PR_SET_PTRACER 0x59616d61
#endif
#ifndef PR_SET_PTRACER_ANY
#define PR_SET_PTRACER_ANY ((unsigned long)-1)
#endif

volatile int counter = 1000;
volatile int health = 50;
static volatile int tick = 0;

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY);
    printf("target started: counter=%d health=%d\n", counter, health);
    while (1) {
        counter++;
        tick++;
        if (tick % 5 == 0) {
            health += 1;
        }
        sleep(1);
    }
    return 0;
}
