# The independent auditor. Build from the repository root:
#   docker build -t merkle-auditor:dev -f MerkleTree.Auditor/Dockerfile .
FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS base
# /data holds auditor-state.json: the tree heads already verified. Mount a volume there, or a restart forgets them.
RUN mkdir /data && chown $APP_UID /data
ENV DATA_DIR=/data \
    ASPNETCORE_HTTP_PORTS=7100
USER $APP_UID
WORKDIR /app
EXPOSE 7100

# The SDK runs on the build machine even for an arm64 image: the output is portable IL (see MerkleTree.Api/Dockerfile).
FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:10.0 AS build
ARG BUILD_CONFIGURATION=Release
WORKDIR /src
# Only the core library and the auditor: the auditor shares no code with the server it checks.
COPY ["MerkleTree/MerkleTree.csproj", "MerkleTree/"]
COPY ["MerkleTree.Auditor/MerkleTree.Auditor.csproj", "MerkleTree.Auditor/"]
RUN dotnet restore "MerkleTree.Auditor/MerkleTree.Auditor.csproj"
COPY ["MerkleTree/", "MerkleTree/"]
COPY ["MerkleTree.Auditor/", "MerkleTree.Auditor/"]
WORKDIR "/src/MerkleTree.Auditor"
RUN dotnet publish "./MerkleTree.Auditor.csproj" -c $BUILD_CONFIGURATION -o /app/publish /p:UseAppHost=false

FROM base AS final
WORKDIR /app
COPY --from=build /app/publish .
ENTRYPOINT ["dotnet", "MerkleTree.Auditor.dll"]
