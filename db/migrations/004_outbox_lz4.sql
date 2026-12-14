-- La file de copie lit chaque corps de lot trois fois (N1, N2, N3) : LZ4 compresse et
-- decompresse beaucoup plus vite que pglz, le compresseur par defaut.
ALTER TABLE outbox ALTER COLUMN body SET COMPRESSION lz4;
ALTER TABLE outbox ALTER COLUMN manifest SET COMPRESSION lz4;
