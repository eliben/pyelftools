int counter = 5;
__thread int per_thread;

int add(int a) { return a + counter + per_thread; }

int twice(int a) { return add(add(a)); }
