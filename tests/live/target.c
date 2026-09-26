/* Deterministic victim process for live tests and smokes.
 * counter and health are volatile globals with known addresses via symbols. */
#include <stdio.h>
#include <unistd.h>

volatile int counter = 1000;
volatile int health = 50;
static volatile int tick = 0;

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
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
