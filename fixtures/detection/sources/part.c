int part(int value)
{
    int total = 0;
    for (int index = 0; index <= value; index++)
        total += index * index;
    return total;
}
