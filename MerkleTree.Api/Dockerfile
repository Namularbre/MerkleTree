FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS base
# /data holds entries.jsonl and, when replicated, the Raft log in /data/raft (mount a volume there). Created before USER so that the app user owns it.
RUN mkdir /data && chown $APP_UID /data
ENV DATA_DIR=/data
USER $APP_UID
WORKDIR /app
EXPOSE 8080
EXPOSE 3262

# The SDK runs on the machine that builds ($BUILDPLATFORM), even when the image is for another one (arm64 for the
# Raspberry Pi cluster): the app is published as portable IL (UseAppHost=false), so no emulation is needed, and the
# runtime image below (aspnet) is multi-arch. Build both with:
#   docker buildx build --platform linux/amd64,linux/arm64 -f MerkleTree.Api/Dockerfile -t <registry>/merkletree-api --push .
FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:10.0 AS build
ARG BUILD_CONFIGURATION=Release
WORKDIR /src
COPY ["MerkleTree.Api/MerkleTree.Api.csproj", "MerkleTree.Api/"]
COPY ["MerkleTree.BLL/MerkleTree.BLL.csproj", "MerkleTree.BLL/"]
COPY ["MerkleTree.Raft/MerkleTree.Raft.csproj", "MerkleTree.Raft/"]
COPY ["MerkleTree/MerkleTree.csproj", "MerkleTree/"]
RUN dotnet restore "MerkleTree.Api/MerkleTree.Api.csproj"
COPY . .
WORKDIR "/src/MerkleTree.Api"
RUN dotnet build "./MerkleTree.Api.csproj" -c $BUILD_CONFIGURATION -o /app/build

FROM build AS publish
ARG BUILD_CONFIGURATION=Release
RUN dotnet publish "./MerkleTree.Api.csproj" -c $BUILD_CONFIGURATION -o /app/publish /p:UseAppHost=false

FROM base AS final
WORKDIR /app
COPY --from=publish /app/publish .
ENTRYPOINT ["dotnet", "MerkleTree.Api.dll"]
