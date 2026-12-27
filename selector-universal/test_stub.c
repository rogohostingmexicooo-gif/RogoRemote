/* Harmless fixture. No remote access, network, files or services. */
#ifndef ROGO_STUB_EXIT
#error Define ROGO_STUB_EXIT
#endif
int main(void) { return ROGO_STUB_EXIT; }
