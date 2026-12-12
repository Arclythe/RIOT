
#pragma once

#include "RadioLib.h"

class SimulationLayer : public PhysicalLayer {
private:
    Module *getMod() override
    {
        return nullptr;
    }
};
