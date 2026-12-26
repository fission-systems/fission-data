#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

int main(int argc, char **argv)
{
    std::vector<std::string> arguments(argv, argv + argc);
    try {
        std::cout << arguments.at(1) << std::endl;
    } catch (const std::out_of_range &error) {
        std::cout << error.what() << std::endl;
    }
    return 0;
}
