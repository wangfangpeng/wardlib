#ifndef WARD_PREVIEW_CRACK_H
#define WARD_PREVIEW_CRACK_H
#ifdef __cplusplus
extern "C" {
#endif

/* NULL only on acceptance. Borrow diagnostic and path, never free either. */
#define WARD_K_API __attribute__((visibility("default")))
WARD_K_API const char *GetDefaultCracklibDict(void);
WARD_K_API const char *FascistCheck(const char *value, const char *path);
WARD_K_API const char *FascistCheckUser(const char *value, const char *path, const char *user,
                                        const char *gecos);
#undef WARD_K_API
#ifdef __cplusplus
}
#endif
#endif
