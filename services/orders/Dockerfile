# DELIBERATE FLAWS for the pipeline demo -- see docs/findings.md:
#   * end-of-life Node.js 20 base image that no longer receives OS patches
#   * dev dependencies shipped in the image
#   * no USER instruction, so the service runs as root
FROM node:20

WORKDIR /app
COPY . .
RUN npm install

EXPOSE 3000
CMD ["node", "src/server.js"]
