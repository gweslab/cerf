#include "host_vibration_motor.h"

#include <QJniObject>
#include <QtCore/qcoreapplication_platform.h>

#include <jni.h>

namespace {

constexpr char kMotorClass[] = "cx/cerf/VibrationMotor";

void CallMotorMethod(const char* method, uintptr_t owner) {
    const QJniObject context = QNativeInterface::QAndroidApplication::context();
    QJniObject::callStaticMethod<void>(kMotorClass, method, "(Landroid/content/Context;J)V", context.object(),
                                       static_cast<jlong>(owner));
}

}

void StartHostVibrationMotor(uintptr_t owner) { CallMotorMethod("start", owner); }

void StopHostVibrationMotor(uintptr_t owner) { CallMotorMethod("stop", owner); }
