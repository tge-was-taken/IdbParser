struct point { int x; int y; };
static int table[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
const char *messages[] = {"hello", "world", "salvage", "repair"};
int add_points(struct point *a, struct point *b) { return a->x + b->x + a->y + b->y; }
int lookup(int i) { return table[i & 15]; }
int pick(int i) {
    switch (i) { case 0: return 10; case 1: return 20; case 2: return 33; case 3: return 47; case 4: return 51; default: return -1; }
}
const char *message(int i) { return messages[i & 3]; }
int main(int argc, char **argv) { struct point p = {argc, 2}, q = {3, 4}; return add_points(&p, &q) + lookup(argc) + pick(argc) + (int)message(argc)[0]; }
