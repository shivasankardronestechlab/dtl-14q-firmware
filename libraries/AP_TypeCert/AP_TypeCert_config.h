#pragma once

#include <AP_HAL/AP_HAL_Boards.h>

/*
  AP_TypeCert: DGCA India type-certification features for the
  Drones TechLab DTL-14Q firmware (Certification Scheme for UAS,
  Clause 7.1 and Annexure E).

  Disabled by default so upstream boards are unaffected. Enabled in the
  Drones_TechLab_H7DV1 hwdef.
 */
#ifndef AP_TYPECERT_ENABLED
#define AP_TYPECERT_ENABLED 0
#endif
