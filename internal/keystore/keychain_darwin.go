//go:build darwin && cgo

package keystore

/*
#cgo LDFLAGS: -framework CoreFoundation -framework Security
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdlib.h>
#include <string.h>

static CFStringRef c6s_string(const char *value) {
    return CFStringCreateWithCString(kCFAllocatorDefault, value, kCFStringEncodingUTF8);
}

static void c6s_query(CFMutableDictionaryRef query, CFStringRef service, CFStringRef account) {
    CFDictionarySetValue(query, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(query, kSecAttrService, service);
    CFDictionarySetValue(query, kSecAttrAccount, account);
}

// Standalone CLI credentials intentionally use the user's file-based Keychain.
// Apple deprecates SecKeychain APIs in favor of the entitlement-backed data
// protection Keychain, which is not a portable store for this unsigned CLI path.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static OSStatus c6s_default_keychain(SecKeychainRef *keychain, CFArrayRef *search_list) {
    OSStatus status = SecKeychainCopyDefault(keychain);
    if (status != errSecSuccess || *keychain == NULL) {
        return status == errSecSuccess ? errSecNoDefaultKeychain : status;
    }
    const void *values[] = { *keychain };
    *search_list = CFArrayCreate(kCFAllocatorDefault, values, 1, &kCFTypeArrayCallBacks);
    if (*search_list == NULL) {
        CFRelease(*keychain);
        *keychain = NULL;
        return errSecAllocate;
    }
    return errSecSuccess;
}

static OSStatus c6s_keychain_status(UInt32 *flags) {
    SecKeychainRef keychain = NULL;
    OSStatus status = SecKeychainCopyDefault(&keychain);
    if (status != errSecSuccess || keychain == NULL) {
        return status == errSecSuccess ? errSecNoDefaultKeychain : status;
    }
    status = SecKeychainGetStatus(keychain, flags);
    CFRelease(keychain);
    return status;
}

static OSStatus c6s_session_status(SessionAttributeBits *flags) {
    SecuritySessionId session;
    return SessionGetInfo(callerSecuritySession, &session, flags);
}
static OSStatus c6s_interaction_get(Boolean *allowed) {
    return SecKeychainGetUserInteractionAllowed(allowed);
}
static OSStatus c6s_interaction_set(Boolean allowed) {
    return SecKeychainSetUserInteractionAllowed(allowed);
}
#pragma clang diagnostic pop

static OSStatus c6s_keychain_get(
    const char *service_value,
    const char *account_value,
    unsigned char **bytes,
    CFIndex *length
) {
    CFStringRef service = c6s_string(service_value);
    CFStringRef account = c6s_string(account_value);
    SecKeychainRef keychain = NULL;
    CFArrayRef search_list = NULL;
    if (service == NULL || account == NULL) {
        if (service != NULL) CFRelease(service);
        if (account != NULL) CFRelease(account);
        return errSecParam;
    }
    OSStatus status = c6s_default_keychain(&keychain, &search_list);
    if (status != errSecSuccess) {
        CFRelease(service);
        CFRelease(account);
        return status;
    }
    CFMutableDictionaryRef query = CFDictionaryCreateMutable(
        kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks
    );
    c6s_query(query, service, account);
    CFDictionarySetValue(query, kSecMatchSearchList, search_list);
    CFDictionarySetValue(query, kSecReturnData, kCFBooleanTrue);
    CFDictionarySetValue(query, kSecMatchLimit, kSecMatchLimitOne);

    CFTypeRef result = NULL;
    status = SecItemCopyMatching(query, &result);
    if (status == errSecSuccess) {
        CFDataRef data = (CFDataRef)result;
        *length = CFDataGetLength(data);
        *bytes = malloc((size_t)*length);
        if (*bytes == NULL && *length > 0) {
            status = errSecAllocate;
        } else if (*length > 0) {
            memcpy(*bytes, CFDataGetBytePtr(data), (size_t)*length);
        }
    }
    if (result != NULL) CFRelease(result);
    CFRelease(query);
    CFRelease(search_list);
    CFRelease(keychain);
    CFRelease(service);
    CFRelease(account);
    return status;
}

static OSStatus c6s_keychain_set(
    const char *service_value,
    const char *account_value,
    const unsigned char *bytes,
    CFIndex length
) {
    CFStringRef service = c6s_string(service_value);
    CFStringRef account = c6s_string(account_value);
    CFDataRef data = CFDataCreate(kCFAllocatorDefault, bytes, length);
    SecKeychainRef keychain = NULL;
    CFArrayRef search_list = NULL;
    if (service == NULL || account == NULL || data == NULL) {
        if (service != NULL) CFRelease(service);
        if (account != NULL) CFRelease(account);
        if (data != NULL) CFRelease(data);
        return errSecParam;
    }
    OSStatus status = c6s_default_keychain(&keychain, &search_list);
    if (status != errSecSuccess) {
        CFRelease(service);
        CFRelease(account);
        CFRelease(data);
        return status;
    }
    CFMutableDictionaryRef query = CFDictionaryCreateMutable(
        kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks
    );
    c6s_query(query, service, account);
    CFDictionarySetValue(query, kSecMatchSearchList, search_list);
    CFMutableDictionaryRef update = CFDictionaryCreateMutable(
        kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks
    );
    CFDictionarySetValue(update, kSecValueData, data);
    status = SecItemUpdate(query, update);
    if (status == errSecItemNotFound) {
        CFDictionaryRemoveValue(query, kSecMatchSearchList);
        CFDictionarySetValue(query, kSecUseKeychain, keychain);
        CFDictionarySetValue(query, kSecValueData, data);
        CFDictionarySetValue(query, kSecAttrAccessible, kSecAttrAccessibleWhenUnlockedThisDeviceOnly);
        status = SecItemAdd(query, NULL);
    }
    CFRelease(update);
    CFRelease(query);
    CFRelease(search_list);
    CFRelease(keychain);
    CFRelease(data);
    CFRelease(service);
    CFRelease(account);
    return status;
}

static OSStatus c6s_keychain_delete(const char *service_value, const char *account_value) {
    CFStringRef service = c6s_string(service_value);
    CFStringRef account = c6s_string(account_value);
    SecKeychainRef keychain = NULL;
    CFArrayRef search_list = NULL;
    if (service == NULL || account == NULL) {
        if (service != NULL) CFRelease(service);
        if (account != NULL) CFRelease(account);
        return errSecParam;
    }
    OSStatus status = c6s_default_keychain(&keychain, &search_list);
    if (status != errSecSuccess) {
        CFRelease(service);
        CFRelease(account);
        return status;
    }
    CFMutableDictionaryRef query = CFDictionaryCreateMutable(
        kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks
    );
    c6s_query(query, service, account);
    CFDictionarySetValue(query, kSecMatchSearchList, search_list);
    status = SecItemDelete(query);
    CFRelease(query);
    CFRelease(search_list);
    CFRelease(keychain);
    CFRelease(service);
    CFRelease(account);
    return status;
}
*/
import "C"

import (
	"errors"
	"sync"
	"unsafe"

	"github.com/c6svault/cli/internal/deviceidentity"
)

type platformStore struct {
	service string
}

// Diagnose performs metadata-only checks in the calling security session. Never
// substitute the GUI user's session or read a credential to implement this probe.
func Diagnose() Diagnostic {
	d := Diagnostic{Backend: "macos_keychain", State: "unknown"}
	var flags C.UInt32
	status := C.c6s_keychain_status(&flags)
	d.OSStatus = int32(status)
	if status == C.errSecSuccess {
		d.State = "locked"
		if flags&C.kSecUnlockStateStatus != 0 {
			d.State = "unlocked"
		}
	} else if status == C.errSecNoDefaultKeychain || status == C.errSecNoSuchKeychain {
		d.State = "missing"
	}
	var sessionFlags C.SessionAttributeBits
	if C.c6s_session_status(&sessionFlags) == C.errSecSuccess {
		d.SessionKnown = true
		d.GraphicalAccess = sessionFlags&C.sessionHasGraphicAccess != 0
		d.TerminalAccess = sessionFlags&C.sessionHasTTY != 0
	}
	return d
}

var credentialOperationMu sync.Mutex

func beginCredentialAccess(operation string) (func() error, error) {
	credentialOperationMu.Lock()
	restore, err := prepareStoreAccess(operation, Diagnose(), interactionControl{
		get: func() (bool, int32) {
			var allowed C.Boolean
			status := C.c6s_interaction_get(&allowed)
			return allowed != 0, int32(status)
		},
		set: func(allowed bool) int32 {
			var value C.Boolean
			if allowed {
				value = 1
			}
			return int32(C.c6s_interaction_set(value))
		},
	})
	if err != nil {
		credentialOperationMu.Unlock()
		return nil, err
	}
	return func() error {
		defer credentialOperationMu.Unlock()
		return restore()
	}, nil
}

func (s platformStore) Get(account string) (value []byte, err error) {
	finish, err := beginCredentialAccess("read")
	if err != nil {
		return nil, err
	}
	defer func() {
		if restoreErr := finish(); restoreErr != nil && err == nil {
			clear(value)
			value, err = nil, restoreErr
		}
	}()
	serviceValue := C.CString(s.service)
	accountValue := C.CString(account)
	defer C.free(unsafe.Pointer(serviceValue))
	defer C.free(unsafe.Pointer(accountValue))

	var bytes *C.uchar
	var length C.CFIndex
	status := C.c6s_keychain_get(serviceValue, accountValue, &bytes, &length)
	if status == C.errSecItemNotFound {
		if d := Diagnose(); d.State == "locked" {
			return nil, accessError("read", int32(status), d.State)
		}
		return nil, deviceidentity.ErrNotFound
	}
	if status != C.errSecSuccess {
		return nil, accessError("read", int32(status), Diagnose().State)
	}
	if bytes == nil || length <= 0 {
		if bytes != nil {
			C.free(unsafe.Pointer(bytes))
		}
		return nil, accessError("read", int32(C.errSecDecode), "unknown")
	}
	defer C.free(unsafe.Pointer(bytes))
	return C.GoBytes(unsafe.Pointer(bytes), C.int(length)), nil
}

func (s platformStore) Set(account string, value []byte) (err error) {
	if len(value) == 0 {
		return errors.New("keychain value must not be empty")
	}
	finish, err := beginCredentialAccess("write")
	if err != nil {
		return err
	}
	defer func() {
		if restoreErr := finish(); restoreErr != nil && err == nil {
			err = restoreErr
		}
	}()
	serviceValue := C.CString(s.service)
	accountValue := C.CString(account)
	defer C.free(unsafe.Pointer(serviceValue))
	defer C.free(unsafe.Pointer(accountValue))
	status := C.c6s_keychain_set(
		serviceValue,
		accountValue,
		(*C.uchar)(unsafe.Pointer(&value[0])),
		C.CFIndex(len(value)),
	)
	if status != C.errSecSuccess {
		return accessError("write", int32(status), Diagnose().State)
	}
	return nil
}

func (s platformStore) Delete(account string) (err error) {
	finish, err := beginCredentialAccess("delete")
	if err != nil {
		return err
	}
	defer func() {
		if restoreErr := finish(); restoreErr != nil && err == nil {
			err = restoreErr
		}
	}()
	serviceValue := C.CString(s.service)
	accountValue := C.CString(account)
	defer C.free(unsafe.Pointer(serviceValue))
	defer C.free(unsafe.Pointer(accountValue))
	status := C.c6s_keychain_delete(serviceValue, accountValue)
	if status == C.errSecItemNotFound {
		if d := Diagnose(); d.State == "locked" {
			return accessError("delete", int32(status), d.State)
		}
	} else if status != C.errSecSuccess {
		return accessError("delete", int32(status), Diagnose().State)
	}
	return nil
}

func (platformStore) Protection() string { return "macos_keychain_this_device_only" }
